import zstandard

from helpers import label, onion_id, sources_of
from torsearch.blocklist import Blocklist
from torsearch.crawler.backfill import backfill_entities, backfill_markup
from torsearch.parse import ParsedPage
from torsearch.store import save_snapshot, upsert_page

A, B, C, D, E = label(1), label(2), label(3), label(4), label(5)


async def stored_page(db, lbl: str, html: str, headers: dict) -> None:
    oid = await onion_id(db, lbl)
    async with db.acquire() as c:
        pid, _ = await upsert_page(c, oid, f"http://{lbl}.onion/", 0)
        await save_snapshot(
            c, pid, status=200, headers=headers, parsed=ParsedPage(title="t", text="x"),
            raw_html=zstandard.ZstdCompressor().compress(html.encode()), content_hash="h", simhash=0, flags=[],
        )


async def test_backfill_registers_onions_hidden_in_stored_markup_and_headers(db):
    html = f'<script>var m = "{C}.onion";</script><a href="http://{B}.onion/">b</a><p>{A}.onion</p>'
    await stored_page(db, A, html, {"content-type": "text/html; charset=utf-8", "link": f"<http://{D}.onion/>"})
    assert await backfill_markup(db, Blocklist()) == (1, 2)
    assert await sources_of(db, f"markup:{A}") == {C, D}
    assert await backfill_markup(db, Blocklist()) == (1, 0)


async def test_backfill_skips_blocked_onions_and_plain_text_mentions(db):
    await stored_page(db, A, f"list\n{C}.onion\n", {"content-type": "text/plain"})
    await stored_page(db, B, f"<script>{E}.onion</script>", {"content-type": "text/html"})
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE address = $1", B)
    assert await backfill_markup(db, Blocklist()) == (1, 0)
    assert await sources_of(db, f"markup:{A}") == set()


async def test_backfill_entities_extracts_new_kinds_dated_by_snapshot(db):
    ih = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a"
    html = f'<p>mail ops@example.com</p><a href="magnet:?xt=urn:btih:{ih}&amp;dn=Dump">get</a><p>{A}.onion</p>'
    await stored_page(db, A, html, {"content-type": "text/html", "x-real-ip": "93.184.216.34"})
    async with db.acquire() as c:
        await c.execute("UPDATE snapshots SET fetched_at = now() - interval '10 days'")
        fetched_at = await c.fetchval("SELECT fetched_at FROM snapshots")
    assert await backfill_entities(db) == (1, 3)
    async with db.acquire() as c:
        rows = await c.fetch(
            "SELECT e.kind, e.value, es.meta, es.first_seen, es.last_seen "
            "FROM entities e JOIN entity_sightings es ON es.entity_id = e.id"
        )
    found = {(r["kind"], r["value"]): r for r in rows}
    assert set(found) == {("email", "ops@example.com"), ("magnet", ih), ("ip", "93.184.216.34")}
    assert found[("magnet", ih)]["meta"] == {"name": "Dump"}
    assert all(r["first_seen"] == r["last_seen"] == fetched_at for r in rows)
    assert await backfill_entities(db) == (1, 0)
