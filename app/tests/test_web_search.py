import re

import pytest

from helpers import label, seed_page

A, B = label(1), label(2)


async def test_home_shows_stats_and_sources(db, client):
    await seed_page(db, A)
    async with db.acquire() as c:
        await c.execute("INSERT INTO seed_runs(source, last_run, found, error) VALUES ('src-x', now(), 5, 'oops')")
    r = await client.get("/")
    assert r.status_code == 200
    assert "Onions" in r.text and "src-x" in r.text and "oops" in r.text


async def test_search_finds_page_and_highlights_terms(db, client):
    await seed_page(db, A, title="Carding Forum", text="fresh dumps daily with escrow")
    await seed_page(db, B, title="Cooking", text="recipes only")
    r = await client.get("/search", params={"q": "dumps"})
    assert r.status_code == 200
    assert A in r.text and B not in r.text
    assert "<mark>dumps</mark>" in r.text
    assert "1 results" in r.text


async def test_search_escapes_html_in_snippets_and_titles(db, client):
    await seed_page(db, A, title="<script>alert(1)</script>", text="evil <img src=x onerror=alert(2)> payload")
    r = await client.get("/search", params={"q": "payload"})
    assert r.status_code == 200
    assert "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text
    assert "<img src=x" not in r.text and "&lt;img src=x" in r.text


@pytest.mark.parametrize("q", ['"a" OR -b &&', "the", "!!!", "a" * 600, "x\x00y", "((", "tsquery:*"])
async def test_search_tolerates_weird_queries(db, client, q):
    await seed_page(db, A, text="something")
    r = await client.get("/search", params={"q": q, "entity": "bogus", "lang": "zz"})
    assert r.status_code == 200


async def test_empty_query_redirects_home(client):
    r = await client.get("/search", params={"q": "   "})
    assert r.status_code == 303 and r.headers["location"] == "/"


async def test_search_filters_online_and_entity(db, client):
    oid, _, _ = await seed_page(db, A, text="shared term alpha")
    await seed_page(db, B, text="shared term beta ops@x.example.com")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET status = 'up' WHERE id = $1", oid)
        bid = await c.fetchval("SELECT id FROM onions WHERE address = $1", B)
        pid = await c.fetchval("SELECT id FROM pages WHERE onion_id = $1", bid)
        eid = await c.fetchval("INSERT INTO entities(kind, value) VALUES ('email', 'ops@x.example.com') RETURNING id")
        await c.execute("INSERT INTO entity_sightings(entity_id, onion_id, page_id) VALUES ($1, $2, $3)", eid, bid, pid)
    online = await client.get("/search", params={"q": "shared", "online": "1"})
    assert A in online.text and B not in online.text
    with_email = await client.get("/search", params={"q": "shared", "entity": "email"})
    assert B in with_email.text and A not in with_email.text


async def test_blocked_onions_are_hidden_from_search(db, client):
    oid, _, _ = await seed_page(db, A, text="hidden gem")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", oid)
    r = await client.get("/search", params={"q": "gem"})
    assert A not in r.text


async def test_static_css_is_served(client):
    r = await client.get("/static/style.css")
    assert r.status_code == 200 and "--bg" in r.text


async def test_static_copy_script_is_served(client):
    r = await client.get("/static/copy.js")
    assert r.status_code == 200 and "clipboard" in r.text


async def test_search_result_url_is_click_to_copy(db, client):
    await seed_page(db, A, path="/forum/thread", text="copyable result")
    r = await client.get("/search", params={"q": "copyable"})
    assert f'data-copy="http://{A}.onion/forum/thread"' in r.text
    assert "/static/copy.js" in r.text


async def test_common_term_is_ranked_among_matches_on_most_reliable_onions(db, client, monkeypatch):
    """Ranking reads each match's large tsvector, so only the RANK_CANDIDATES matches on the
    most reliable onions are ranked: a noisier page on an unreliable onion drops out."""
    from torsearch.web import queries

    monkeypatch.setattr(queries, "RANK_CANDIDATES", 2)
    C = label(3)
    for lbl, reliability, text in ((A, 0.9, "bitcoin"), (B, 0.5, "bitcoin " * 5), (C, 0.1, "bitcoin " * 50)):
        oid, _, _ = await seed_page(db, lbl, text=text)
        async with db.acquire() as c:
            await c.execute("UPDATE onions SET reliability = $2 WHERE id = $1", oid, reliability)
    r = await client.get("/search", params={"q": "bitcoin"})
    assert C not in r.text
    assert A in r.text and B in r.text and r.text.index(B) < r.text.index(A)


async def test_slow_word_search_shows_hint_instead_of_error(client, monkeypatch):
    from torsearch.web import queries

    async def too_slow(*args, **kwargs):
        raise queries.SearchTimeout

    monkeypatch.setattr(queries, "search", too_slow)
    r = await client.get("/search", params={"q": "anything"})
    assert r.status_code == 200 and "took too long" in r.text


async def _reliability(db, lbl, reliability):
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET reliability = $2 WHERE address = $1", lbl, reliability)


async def test_tiers_of_best_onions_give_the_candidates_all_matches_would(db, client, monkeypatch):
    """Candidates are looked for among the best onions first. A tier includes every onion
    tied with its last one, so it holds the same first matches as all onions would."""
    from torsearch.web import queries

    monkeypatch.setattr(queries, "RANK_CANDIDATES", 2)
    monkeypatch.setattr(queries, "SEARCH_TIERS", (1, 2))
    C, D = label(3), label(4)
    for lbl in (A, C, B, D):  # C's page gets a lower id than B's
        await seed_page(db, lbl, text="tiered")
    for lbl, reliability in ((A, 0.9), (B, 0.5), (C, 0.5), (D, 0.1)):
        await _reliability(db, lbl, reliability)
    # Tier 1 (A) has 1 match; tier 2 is A plus both onions tied at 0.5, and C's page is first.
    body = (await client.get("/search", params={"q": "tiered"})).text
    assert A in body and C in body and B not in body and D not in body


async def test_word_on_no_tier_is_found_among_all_onions(db, client, monkeypatch):
    from torsearch.web import queries

    monkeypatch.setattr(queries, "SEARCH_TIERS", (1, 2))
    C = label(3)
    for lbl, reliability in ((A, 0.9), (B, 0.5), (C, 0.1)):
        await seed_page(db, lbl, text="common" if lbl != C else "common rare")
        await _reliability(db, lbl, reliability)
    body = (await client.get("/search", params={"q": "rare"})).text
    assert C in body and "1 results" in body


async def test_turning_a_page_reuses_the_ranked_matches(db, client, monkeypatch):
    from torsearch.web import queries

    await seed_page(db, A, text="pageable")
    searched = []
    real = queries._candidates

    async def counting(conn, q, *args):
        searched.append(q)
        return await real(conn, q, *args)

    monkeypatch.setattr(queries, "_candidates", counting)
    first = await client.get("/search", params={"q": "pageable"})
    await client.get("/search", params={"q": "pageable", "page": 2})
    await client.get("/search", params={"q": "pageable", "online": "1"})
    assert A in first.text and searched == ["pageable", "pageable"]  # other filters search again


async def test_home_estimates_large_tables(db, client):
    await seed_page(db, A)
    async with db.acquire() as c:
        await c.execute("INSERT INTO entities(kind, value) SELECT 'email', g || '@x.example' FROM generate_series(1, 120000) g")
        await c.execute("ANALYZE entities")
    body = (await client.get("/")).text
    entities = re.search(r'<div class="num">≈(\d+)</div><div class="lbl">Entities</div>', body)
    assert entities and abs(int(entities.group(1)) - 120000) < 6000
    assert '<div class="num">1</div><div class="lbl">Pages</div>' in body  # small: counted exactly
