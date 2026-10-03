import hashlib

from helpers import label, onion_id, seed_page
from torsearch.blocklist import Blocklist
from torsearch.parse import ParsedPage
from torsearch.store import (
    apply_address_blocklist, block_onion, onion_ids, register_onions, replace_links,
    save_entities, save_snapshot, touch_page, upsert_page,
)

A, B, C = label(1), label(2), label(3)


async def test_register_onions_validates_dedupes_and_records_sources(db):
    async with db.acquire() as c:
        new = await register_onions(c, [
            (A, "s1", "http://ref/1"), (A.upper(), "s2", None), (B, "s1", None),
            ("notanonion", "s1", None), (A, "s1", "dup"),
        ], Blocklist())
        assert new == 2
        assert await register_onions(c, [(A, "s3", None)], Blocklist()) == 0
        sources = await c.fetch(
            "SELECT source, ref_url FROM onion_sources s JOIN onions o ON o.id = s.onion_id "
            "WHERE o.address = $1 ORDER BY source", A,
        )
    assert [(r["source"], r["ref_url"]) for r in sources] == [("s1", "http://ref/1"), ("s2", None), ("s3", None)]


async def test_register_onions_skips_blocklisted(db):
    bl = Blocklist({(hashlib.md5(f"{B}.onion".encode()).hexdigest(), "md5")})
    async with db.acquire() as c:
        assert await register_onions(c, [(A, "s", None), (B, "s", None)], bl) == 1
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 0


async def test_save_snapshot_strips_nul_bytes_before_storage(db):
    # Postgres text/jsonb reject "\x00" (CharacterNotInRepertoireError); without
    # stripping it, an entire page - including its root page - is silently lost (I4).
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        pid, _ = await upsert_page(c, oid, f"http://{A}.onion/", 0)
        parsed = ParsedPage(
            title="Leak\x00 Archive", text="line one\x00\nline two",
            meta={"desc\x00ription": "nul\x00led"}, lang="en",
        )
        sid = await save_snapshot(
            c, pid, status=200, headers={"server": "ng\x00inx"}, parsed=parsed, raw_html=None,
            content_hash="h2", simhash=1, flags=[],
        )
        row = await c.fetchrow("SELECT * FROM snapshots WHERE id = $1", sid)
        page = await c.fetchrow("SELECT title FROM pages WHERE id = $1", pid)
    assert "\x00" not in row["title"] and row["title"] == "Leak Archive"
    assert "\x00" not in row["body_text"]
    assert row["server"] == "nginx"
    assert row["meta"] == {"description": "nulled"}
    assert page["title"] == "Leak Archive"


async def test_upsert_page_and_snapshot_make_page_searchable(db):
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        pid, latest = await upsert_page(c, oid, f"http://{A}.onion/", 0)
        assert latest is None
        parsed = ParsedPage(title="Carding Forum", text="fresh dumps daily", meta={"description": "cc shop"}, lang="en")
        sid = await save_snapshot(
            c, pid, status=200, headers={"server": "nginx"}, parsed=parsed, raw_html=b"<html>",
            content_hash="h1", simhash=-5, flags=["rule:1"],
        )
        pid2, latest2 = await upsert_page(c, oid, f"http://{A}.onion/", 2)
        assert (pid2, latest2) == (pid, "h1")
        row = await c.fetchrow("SELECT * FROM snapshots WHERE id = $1", sid)
        assert row["server"] == "nginx" and row["simhash"] == -5 and row["flags"] == ["rule:1"]
        assert row["meta"] == {"description": "cc shop"} and row["lang"] == "en"
        page = await c.fetchrow("SELECT * FROM pages WHERE id = $1", pid)
        assert page["latest_snapshot_id"] == sid and page["title"] == "Carding Forum" and page["depth"] == 0
        for q in ("carding", "dumps", "shop"):
            assert await c.fetchval(
                "SELECT count(*) FROM pages WHERE tsv @@ websearch_to_tsquery('english', $1)", q
            ) == 1
        await touch_page(c, pid)


async def test_replace_links_and_entities_are_idempotent(db):
    _, pid, _ = await seed_page(db, A)
    await onion_id(db, B)
    async with db.acquire() as c:
        ids = await onion_ids(c, [B, C])
        assert list(ids) == [B]
        links = [(f"http://{B}.onion/x", "x"), (f"http://{C}.onion/", "unknown onion")]
        await replace_links(c, pid, links, ids)
        await replace_links(c, pid, links, ids)
        assert await c.fetchval("SELECT count(*) FROM links WHERE from_page_id = $1", pid) == 1
        assert await c.fetchval("SELECT to_path FROM links WHERE from_page_id = $1", pid) == "/x"
        oid = await c.fetchval("SELECT onion_id FROM pages WHERE id = $1", pid)
        ents = {("email", "a@b.com"): {}, ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"): {}}
        await save_entities(c, oid, pid, ents)
        await save_entities(c, oid, pid, ents)
        await save_entities(c, oid, pid, {})
        assert await c.fetchval("SELECT count(*) FROM entities") == 2
        assert await c.fetchval("SELECT count(*) FROM entity_sightings") == 2


async def test_save_entities_stores_sighting_meta_and_keeps_last_seen_monotonic(db):
    oid, pid, _ = await seed_page(db, A)
    key = ("magnet", "c12fe1c06bba254a9dc9f519b335aa7c1367a88a")
    sighting = "SELECT meta, first_seen, last_seen FROM entity_sightings"
    async with db.acquire() as c:
        await save_entities(c, oid, pid, {key: {"name": "Old\x00Name", "trackers": ["udp://t\x00r"], "size": 5}})
        first = await c.fetchrow(sighting)
        assert first["meta"] == {"name": "OldName", "trackers": ["udp://tr"], "size": 5}
        await save_entities(c, oid, pid, {key: {"name": "New Name"}})
        second = await c.fetchrow(sighting)
        assert second["meta"] == {"name": "New Name"}
        assert second["first_seen"] == first["first_seen"] and second["last_seen"] >= first["last_seen"]
        # A backfill replaying an older snapshot must not move last_seen backwards.
        older = await c.fetchval("SELECT now() - interval '30 days'")
        await save_entities(c, oid, pid, {key: {"name": "New Name"}}, seen_at=older)
        assert (await c.fetchrow(sighting))["last_seen"] == second["last_seen"]
        other = ("ip", "8.8.8.8")
        await save_entities(c, oid, pid, {other: {"in": "link"}}, seen_at=older)
        row = await c.fetchrow(
            "SELECT es.first_seen, es.last_seen FROM entity_sightings es JOIN entities e ON e.id = es.entity_id "
            "WHERE e.kind = 'ip'"
        )
        assert row["first_seen"] == older and row["last_seen"] == older


async def test_block_onion_purges_content_and_apply_blocklist(db):
    oid, _, _ = await seed_page(db, A)
    await seed_page(db, B)
    async with db.acquire() as c:
        await block_onion(c, oid, "manual")
        row = await c.fetchrow("SELECT blocked, block_reason FROM onions WHERE id = $1", oid)
        assert row["blocked"] and row["block_reason"] == "manual"
        assert await c.fetchval("SELECT count(*) FROM pages WHERE onion_id = $1", oid) == 0
        n = await apply_address_blocklist(c, Blocklist({(B, "addr")}))
        assert n == 1
        assert await c.fetchval("SELECT blocked FROM onions WHERE address = $1", B)
        assert await apply_address_blocklist(c, Blocklist()) == 0


async def test_onion_links_count_links_between_onions_as_they_change(db):
    """Triggers on links keep onion_links, the onion page's inbound/outbound counts, in step."""
    oa, first, _ = await seed_page(db, A)
    _, second, _ = await seed_page(db, A, path="/two")
    await onion_id(db, B)
    await onion_id(db, C)

    async def counts(c):
        rows = await c.fetch(
            "SELECT o.address, k.n FROM onion_links k JOIN onions o ON o.id = k.to_onion_id "
            "WHERE k.from_onion_id = $1 AND k.n > 0", oa,
        )
        return {r["address"]: r["n"] for r in rows}

    async with db.acquire() as c:
        ids = await onion_ids(c, [B, C])
        to_b = [(f"http://{B}.onion/x", "x"), (f"http://{B}.onion/y", "y"), (f"http://{B}.onion/x", "dup")]
        await replace_links(c, first, [*to_b, (f"http://{C}.onion/", "c")], ids)
        await replace_links(c, second, [(f"http://{B}.onion/x", "x")], ids)
        assert await counts(c) == {B: 3, C: 1}
        await replace_links(c, first, [(f"http://{C}.onion/", "c")], ids)  # recrawled without its B links
        assert await counts(c) == {B: 1, C: 1}
        assert await c.fetchval("SELECT sum(n) FROM onion_links") == await c.fetchval("SELECT count(*) FROM links")
        await block_onion(c, oa, "manual")
        assert await c.fetchval("SELECT count(*) FROM onion_links WHERE n > 0") == 0
