import zstandard

from helpers import label, onion_id, sources_of
from torsearch.blocklist import Blocklist, Rule
from torsearch.crawler.pipeline import OnionCtx, process_page
from torsearch.fetch import FetchResult
from torsearch.watchlists import Watchlist

A, B, C, D = label(1), label(2), label(3), label(4)
ROOT = f"http://{A}.onion/"

PAGE = f"""<html lang="en"><head><title>Acme Leaks</title>
<meta name="description" content="leak site"><link rel="icon" href="/i.ico"></head>
<body><p>Contact ops@leaks.example.com</p><p>Backup mirror: {C}.onion</p><p>Also {A}.onion</p>
<a href="/about">About</a><a href="http://{B}.onion/">Partner</a></body></html>"""


def result(body: str, url=ROOT, ctype="text/html") -> FetchResult:
    return FetchResult(
        url=url, final_url=url, status=200, headers={"content-type": ctype, "server": "nginx"},
        content_type=ctype, body=body.encode(),
    )


async def ctx(db) -> OnionCtx:
    return OnionCtx(id=await onion_id(db, A), label=A, is_hub=False)


async def run(db, onion, res, *, url=ROOT, depth=0, blocklist=None, watchlists=(), hub_threshold=20):
    async with db.acquire() as c:
        return await process_page(
            c, onion, url, depth, res, blocklist=blocklist or Blocklist(), watchlists=list(watchlists),
            store_raw_html=True, hub_threshold=hub_threshold,
        )


async def test_new_page_stores_snapshot_links_entities_and_discovers_onions(db):
    onion = await ctx(db)
    out = await run(db, onion, result(PAGE))
    assert out.changed and not out.blocked and out.snapshot_id
    assert out.internal_links == [f"http://{A}.onion/about"]
    assert out.favicon_url == f"http://{A}.onion/i.ico"
    async with db.acquire() as c:
        snap = await c.fetchrow("SELECT * FROM snapshots WHERE id = $1", out.snapshot_id)
        assert snap["title"] == "Acme Leaks" and snap["server"] == "nginx"
        assert snap["meta"]["description"] == "leak site"
        assert zstandard.ZstdDecompressor().decompress(snap["raw_html"]) == PAGE.encode()
        found = {r["address"] for r in await c.fetch(
            "SELECT o.address FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE s.source = $1",
            f"crawl:{A}",
        )}
        assert found == {B, C}
        assert await c.fetchval("SELECT count(*) FROM links") == 1
        ents = {(r["kind"], r["value"]) for r in await c.fetch("SELECT kind, value FROM entities")}
        assert ("email", "ops@leaks.example.com") in ents
        assert ("onion", C) in ents and ("onion", A) not in ents
        o = await c.fetchrow("SELECT title, root_content_hash, root_simhash, is_hub FROM onions WHERE id = $1", onion.id)
        assert o["title"] == "Acme Leaks" and o["root_content_hash"] and not o["is_hub"]



async def test_entities_come_from_links_headers_and_text_with_sighting_meta(db):
    ih = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a"
    html = f"""<title>t</title><body><p>Our clearnet box: 178.17.170.137</p>
    <a href="magnet:?xt=urn:btih:{ih}&amp;xl=2048">Leaked DB dump</a>
    <a href="https://twitter.com/intent/tweet?url=x">share</a><a href="https://x.com/OpsTeam">follow</a></body>"""
    res = result(html)
    res.headers["x-real-ip"] = "93.184.216.34"
    await run(db, await ctx(db), res)
    async with db.acquire() as c:
        rows = await c.fetch(
            "SELECT e.kind, e.value, es.meta FROM entities e JOIN entity_sightings es ON es.entity_id = e.id"
        )
    found = {(r["kind"], r["value"]): r["meta"] for r in rows}
    assert found[("magnet", ih)] == {"name": "Leaked DB dump", "size": 2048}
    assert found[("ip", "93.184.216.34")] == {"in": "header:x-real-ip"}
    assert found[("ip", "178.17.170.137")] == {}
    assert found[("x", "opsteam")] == {}
    assert ("x", "intent") not in found

async def test_first_front_page_marks_the_onion_reached_and_a_same_page_onion_a_mirror(db):
    onion = await ctx(db)
    await run(db, onion, result("<title>deep</title>only a subpage"), url=f"http://{A}.onion/deep", depth=1)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT first_reached_at FROM onions WHERE id = $1", onion.id) is None
    await run(db, onion, result(PAGE))
    mirror = OnionCtx(id=await onion_id(db, D), label=D, is_hub=False)
    await run(db, mirror, result(PAGE, url=f"http://{D}.onion/"), url=f"http://{D}.onion/")
    async with db.acquire() as c:
        rows = {r["id"]: r for r in await c.fetch("SELECT id, first_reached_at, mirror_of FROM onions")}
    assert rows[onion.id]["first_reached_at"] and rows[onion.id]["mirror_of"] is None
    assert rows[mirror.id]["mirror_of"] == onion.id


async def test_unchanged_content_does_not_create_new_snapshot(db):
    onion = await ctx(db)
    first = await run(db, onion, result(PAGE))
    second = await run(db, onion, result(PAGE))
    third = await run(db, onion, result(PAGE.replace("Acme", "Globex")))
    assert first.changed and not second.changed and third.changed
    assert second.internal_links == first.internal_links
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM snapshots") == 2


async def test_block_rule_blocks_onion_and_purges_pages(db):
    onion = await ctx(db)
    await run(db, onion, result("<title>ok</title>fine"), url=f"http://{A}.onion/other", depth=1)
    bl = Blocklist(rules=[Rule(7, "keyword", "leaks", "block")])
    out = await run(db, onion, result(PAGE), blocklist=bl)
    assert out.blocked and out.internal_links == []
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT blocked, block_reason FROM onions WHERE id = $1", onion.id)
        assert row["blocked"] and row["block_reason"] == "rule:7"
        assert await c.fetchval("SELECT count(*) FROM pages") == 0


async def test_flag_rule_is_recorded_on_snapshot(db):
    onion = await ctx(db)
    out = await run(db, onion, result(PAGE), blocklist=Blocklist(rules=[Rule(3, "keyword", "mirror", "flag")]))
    async with db.acquire() as c:
        assert await c.fetchval("SELECT flags FROM snapshots WHERE id = $1", out.snapshot_id) == ["rule:3"]


async def test_watchlist_hit_creates_alert(db):
    onion = await ctx(db)
    async with db.acquire() as c:
        wid = await c.fetchval("INSERT INTO watchlists(name, kind, pattern) VALUES ('a', 'keyword', 'acme') RETURNING id")
    out = await run(db, onion, result(PAGE), watchlists=[Watchlist(wid, "a", "keyword", "acme")])
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM alerts WHERE snapshot_id = $1", out.snapshot_id) == 1


async def test_hub_detection_uses_threshold(db):
    onion = await ctx(db)
    page = f"<a href='http://{B}.onion/'>b</a><a href='http://{C}.onion/'>c</a> {D}.onion"
    await run(db, onion, result(page), hub_threshold=3)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT is_hub FROM onions WHERE id = $1", onion.id)


async def test_page_with_nul_bytes_is_stored_not_dropped(db):
    # Binary-ish text/plain dumps (leaks, pastes) routinely contain "\x00"; Postgres
    # rejects it, and before I4 the whole page - including the root page's title and
    # content hash - was silently lost when that happened (CharacterNotInRepertoireError).
    onion = await ctx(db)
    out = await run(db, onion, result(f"leaked db dump\x00 with {B}.onion inside", ctype="text/plain"))
    assert out.changed and out.snapshot_id
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT body_text FROM snapshots WHERE id = $1", out.snapshot_id)
    assert "\x00" not in row["body_text"]
    assert "leaked db dump" in row["body_text"]


async def test_plain_text_page_is_indexed(db):
    onion = await ctx(db)
    out = await run(db, onion, result(f"paste with {B}.onion inside", ctype="text/plain"))
    assert out.changed
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 1


E, F = label(5), label(6)
MARKUP_PAGE = f"""<html><head><title>Mirrors</title>
<script>var backup = "http://{C}.onion/"; var self = "{A}.onion";</script></head>
<body><!-- old mirror: {D}.onion --><img src="http://{E}.onion/logo.png">
<a href="http://{B}.onion/">Partner</a></body></html>"""


async def test_onions_only_in_markup_or_headers_are_registered_as_markup(db):
    onion = await ctx(db)
    res = result(MARKUP_PAGE)
    res.headers["content-security-policy"] = f"img-src 'self' http://{F}.onion"
    await run(db, onion, res, hub_threshold=2)
    assert await sources_of(db, f"crawl:{A}") == {B}
    assert await sources_of(db, f"markup:{A}") == {C, D, E, F}
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM links") == 1
        assert not await c.fetchval("SELECT is_hub FROM onions WHERE id = $1", onion.id)


async def test_plain_text_onions_are_crawl_provenance_not_markup(db):
    onion = await ctx(db)
    await run(db, onion, result(f"mirror list\n{B}.onion\n", ctype="text/plain"))
    assert await sources_of(db, f"crawl:{A}") == {B}
    assert await sources_of(db, f"markup:{A}") == set()
