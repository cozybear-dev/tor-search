"""'contains' search mode: literal, case-insensitive substring match anywhere in title/body."""
from helpers import label, seed_page
from torsearch.web.queries import highlight_contains, like_pattern

A, B = label(1), label(2)


def search(client, q, **extra):
    return client.get("/search", params={"q": q, "contains": "1", **extra})


def test_like_pattern_escapes_wildcards():
    assert like_pattern("100%") == r"%100\%%"
    assert like_pattern("a_b") == r"%a\_b%"
    assert like_pattern("c:\\x") == r"%c:\\x%"


def test_highlight_contains_marks_every_match_and_escapes_html():
    out = str(highlight_contains("<b>BitCoin</b> and coin", "coin"))
    assert out == "&lt;b&gt;Bit<mark>Coin</mark>&lt;/b&gt; and <mark>coin</mark>"


async def test_matches_mid_word_case_insensitively(db, client):
    await seed_page(db, A, text="Donate to our Bitcoin wallet")
    await seed_page(db, B, text="recipes only")
    r = await search(client, "COIN")
    assert r.status_code == 200
    assert A in r.text and B not in r.text
    assert "Bit<mark>coin</mark>" in r.text
    assert "1 results" in r.text


async def test_matches_in_title(db, client):
    await seed_page(db, A, title="XyzMarketplace", text="nothing relevant")
    assert A in (await search(client, "market")).text


async def test_sql_wildcards_are_literal(db, client):
    await seed_page(db, A, text="purity 100% guaranteed, code a_b")
    await seed_page(db, B, text="purity 1000 guaranteed, code axb")
    assert B not in (await search(client, "0% g")).text
    r = await search(client, "a_b")
    assert A in r.text and B not in r.text


async def test_short_query_shows_hint_instead_of_scanning(db, client):
    await seed_page(db, A, text="ab ab ab")
    r = await search(client, "ab")
    assert r.status_code == 200
    assert "at least 3 characters" in r.text and A not in r.text


async def test_contains_escapes_page_html(db, client):
    await seed_page(db, A, title="<script>alert(1)</script>", text="evil <img src=x onerror=alert(2)> payload")
    r = await search(client, "payloa")
    assert "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text
    assert "<img src=x" not in r.text and "&lt;img src=x" in r.text


async def test_contains_respects_filters_and_blocking(db, client):
    up, _, _ = await seed_page(db, A, text="shared fragment qqzz")
    blocked, _, _ = await seed_page(db, B, text="shared fragment qqzz")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET status = 'up' WHERE id = $1", up)
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", blocked)
    r = await search(client, "qqz", online="1")
    assert A in r.text and B not in r.text


async def test_checkbox_state_and_paging_keep_contains_mode(db, client):
    for i in range(25):
        await seed_page(db, label(10 + i), text=f"page {i} with zzfragment")
    r = await search(client, "zzfrag")
    assert 'name="contains" value="1" checked' in r.text
    assert "contains=1" in r.text.split('class="pager"')[1]
    # No full count in contains mode (it would double the scan): "N+" while more pages exist.
    assert "20+ results" in r.text
    last = await search(client, "zzfrag", page="2")
    assert "25 results" in last.text


async def test_trigram_indexes_exist(db):
    async with db.acquire() as c:
        names = {r["indexname"] for r in await c.fetch("SELECT indexname FROM pg_indexes WHERE tablename = 'snapshots'")}
    assert {"snapshots_title_trgm_idx", "snapshots_body_trgm_idx"} <= names


async def test_slow_contains_search_shows_hint_instead_of_error(db, client, monkeypatch):
    from torsearch.web import queries

    async def too_slow(*args, **kwargs):
        raise queries.SearchTimeout

    monkeypatch.setattr(queries, "search_contains", too_slow)
    r = await search(client, "anything")
    assert r.status_code == 200 and "took too long" in r.text
