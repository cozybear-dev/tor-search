import re

from helpers import label, onion_id, seed_page
from torsearch.blocklist import Blocklist, Rule
from torsearch.store import apply_content_rules, register_onions
from torsearch.web.queries import seed_runs_with_yield

A, B, C = label(1), label(2), label(3)


async def test_apply_content_rules_blocks_only_on_block_action(db):
    await seed_page(db, A, text="forbidden material")
    await seed_page(db, B, text="flag me")
    async with db.acquire() as c:
        n = await apply_content_rules(c, Blocklist(rules=[Rule(1, "keyword", "forbidden", "block"), Rule(2, "keyword", "flag", "flag")]))
        assert n == 1
        rows = {r["address"]: r["blocked"] for r in await c.fetch("SELECT address, blocked FROM onions")}
        assert rows == {A: True, B: False}
        assert await apply_content_rules(c, Blocklist()) == 0


async def test_admin_page_renders(client):
    assert (await client.get("/admin")).status_code == 200


async def test_add_seeds(db, client):
    r = await client.post("/admin/seeds", data={"text": f"{A}\nsee http://{B}.onion/x\njunk"})
    assert r.status_code == 303
    async with db.acquire() as c:
        rows = await c.fetch("SELECT o.address FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE s.source = 'manual-ui'")
    assert {r["address"] for r in rows} == {A, B}


async def test_rules_add_apply_and_delete(db, client):
    await seed_page(db, A, text="forbidden stuff")
    assert (await client.post("/admin/rules", data={"kind": "regex", "pattern": "([", "action": "block"})).status_code == 400
    assert (await client.post("/admin/rules", data={"kind": "keyword", "pattern": "x", "action": "nuke"})).status_code == 400
    assert (await client.post("/admin/rules", data={"kind": "keyword", "pattern": "forbidden", "action": "block"})).status_code == 303
    assert (await client.post("/admin/apply-rules")).status_code == 303
    assert A not in (await client.get("/search", params={"q": "forbidden"})).text
    async with db.acquire() as c:
        rid = await c.fetchval("SELECT id FROM blocklist_rules")
    assert (await client.post(f"/admin/rules/{rid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_rules") == 0


async def test_manual_block_hides_onion(db, client):
    await seed_page(db, A, text="target")
    r = await client.post("/admin/block", data={"entry": f"http://{A}.onion/"})
    assert r.status_code == 303
    assert (await client.get(f"/onion/{A}")).status_code == 404
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_entries WHERE value = $1 AND source_id IS NULL", A) == 1
    assert (await client.post("/admin/block", data={"entry": "not valid"})).status_code == 400


async def test_blocklist_source_add_triggers_reload_and_delete(db, client):
    async with db.acquire() as c:
        await c.execute("INSERT INTO seed_runs(source, last_run, found) VALUES ('blocklists', now(), 0)")
    r = await client.post("/admin/blocklist-sources", data={"location": "https://example.org/list.txt"})
    assert r.status_code == 303
    async with db.acquire() as c:
        sid = await c.fetchval("SELECT id FROM blocklist_sources WHERE location = 'https://example.org/list.txt'")
        assert sid is not None
        assert await c.fetchval("SELECT count(*) FROM seed_runs WHERE source = 'blocklists'") == 0
    assert (await client.post(f"/admin/blocklist-sources/{sid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_sources") == 0


async def test_recrawl_and_run_seeders(db, client):
    oid = await onion_id(db, C)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET next_crawl_at = now() + interval '7 days', locked_until = now() + interval '1 hour' WHERE id = $1", oid)
        await c.execute("INSERT INTO seed_runs(source, last_run, found) VALUES ('x', now(), 1)")
    r = await client.post(f"/admin/recrawl/{C}")
    assert r.status_code == 303 and r.headers["location"] == f"/onion/{C}"
    assert (await client.post("/admin/run-seeders")).status_code == 303
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT next_crawl_at <= now() AS due, locked_until FROM onions WHERE id = $1", oid)
        assert row["due"] and row["locked_until"] is None
        assert await c.fetchval("SELECT count(*) FROM seed_runs") == 0


async def test_seed_runs_with_yield_counts_onions_no_crawl_derived_source_reached(db, client):
    D, E = label(4), label(5)
    async with db.acquire() as c:
        await c.execute("INSERT INTO seed_runs(source, last_run, found) VALUES ('list-a', now(), 3), ('list-b', now(), 2)")
        await register_onions(c, [
            (A, "list-a", None), (A, f"crawl:{C}", None),      # linked by a crawled page
            (B, "list-a", None),                               # only list-a knows it; it was up once
            (E, "list-a", None),                               # only list-a knows it; never up
            (C, "list-b", None), (C, f"markup:{A}", None),     # found in a crawled page's markup
            (D, "list-b", None), (D, f"redirect:{A}", None),   # a crawled onion redirects to it
        ], Blocklist())
        await c.execute("UPDATE onions SET last_seen_up = now() WHERE address = $1", B)
        rows = {r["source"]: (r["only_here"], r["only_here_up"]) for r in await seed_runs_with_yield(c)}
    assert rows == {"list-a": (2, 1), "list-b": (0, 0)}
    html = (await client.get("/admin")).text
    assert re.search(r"<td>list-a</td>.*?<td>2</td><td>1</td>", html, re.S)


async def test_seed_yield_query_can_use_the_partial_seed_source_index(db):
    """crawl:* rows are nearly all of onion_sources; the yield query stays fast only while its
    filter on seed sources matches the partial index's predicate."""
    from torsearch.web import queries

    async with db.acquire() as c, c.transaction():
        await c.execute("SET LOCAL enable_seqscan = off")
        plan = "\n".join(r[0] for r in await c.fetch("EXPLAIN " + queries._SEED_YIELD))
    assert "onion_sources_seed_idx" in plan
