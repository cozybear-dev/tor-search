from helpers import label, seed_page
from torsearch.web.queries import diff_lines, uptime_class

A, B, C = label(1), label(2), label(3)


def test_uptime_class_thresholds():
    assert [uptime_class(x) for x in (None, 1.0, 0.95, 0.6, 0.1)] == ["none", "good", "good", "mid", "bad"]


def test_diff_lines_classifies_changes():
    lines = diff_lines("a\nb\nc", "a\nB\nc")
    assert ("del", "-b") in lines and ("add", "+B") in lines and lines[0][0] == "hunk"
    assert diff_lines("same", "same") == []


async def test_onion_detail_shows_metadata_uptime_and_mirrors(db, client):
    oid, _, _ = await seed_page(db, A, title="Leak Site", text="alpha", meta={"generator": "WordPress"})
    other, _, _ = await seed_page(db, B, title="Leak Site clone", text="alpha")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET root_content_hash = 'same', root_simhash = 12345 WHERE id = ANY($1::bigint[])", [oid, other])
        await c.execute("INSERT INTO probes(onion_id, ok, status_code, latency_ms, socks_error) VALUES ($1, false, NULL, 30000, 240)", oid)
        await c.execute("INSERT INTO uptime_daily(onion_id, day, checks, ok) VALUES ($1, current_date, 4, 4)", oid)
    r = await client.get(f"/onion/{A}.onion")
    assert r.status_code == 200
    body = r.text
    assert "Leak Site" in body and "WordPress" in body and "nginx" in body
    assert body.count('class="cell') == 90 and 'class="cell good"' in body
    assert "onion descriptor not found" in body
    assert B in body and "identical content" in body
    assert f'data-copy="{A}.onion"' in body and "/static/copy.js" in body


async def test_onion_detail_lists_each_linking_onion_once_most_links_first(db, client):
    D, blocked = label(4), label(5)
    await seed_page(db, C, text="target")
    async with db.acquire() as c:
        target = await c.fetchval("SELECT id FROM onions WHERE address = $1", C)
    for lbl, path in ((D, "/"), (D, "/second"), (A, "/"), (blocked, "/")):
        _, pid, _ = await seed_page(db, lbl, path=path, text="links out")
        async with db.acquire() as c:
            await c.execute("INSERT INTO links(from_page_id, to_onion_id, to_path) VALUES ($1, $2, '/')",
                            pid, target)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE address = $1", blocked)
    body = (await client.get(f"/onion/{C}")).text
    assert body.count(f'href="/onion/{D}"') == 1 and body.count(f'href="/onion/{A}"') == 1
    assert blocked not in body
    assert body.index(f'href="/onion/{D}"') < body.index(f'href="/onion/{A}"')  # 2 linking pages vs 1


async def test_unknown_or_blocked_onion_is_404(db, client):
    assert (await client.get(f"/onion/{C}")).status_code == 404
    assert (await client.get("/onion/not-an-onion")).status_code == 404
    oid, _, _ = await seed_page(db, A)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", oid)
    assert (await client.get(f"/onion/{A}")).status_code == 404


async def test_page_history_snapshot_and_diff(db, client):
    _, pid, s1 = await seed_page(db, A, title="v1", text="line one\n<b>bold</b>")
    _, _, s2 = await seed_page(db, A, title="v2", text="line one\nline two")
    _, _, other = await seed_page(db, B, text="x")
    history = await client.get(f"/page/{pid}")
    assert history.status_code == 200 and f"/diff?a={s1}&b={s2}" in history.text
    snap = await client.get(f"/snapshot/{s1}")
    assert snap.status_code == 200 and "&lt;b&gt;bold&lt;/b&gt;" in snap.text
    diff = await client.get("/diff", params={"a": s1, "b": s2})
    assert diff.status_code == 200 and "+line two" in diff.text
    assert (await client.get("/diff", params={"a": s1, "b": other})).status_code == 404
    assert (await client.get("/page/999999")).status_code == 404
    assert (await client.get("/snapshot/999999")).status_code == 404


async def test_onion_list_filters_by_status(db, client):
    oid, _, _ = await seed_page(db, A, title="Up One")
    await seed_page(db, B, title="Unknown One")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET status = 'up' WHERE id = $1", oid)
    r = await client.get("/onions", params={"status": "up", "sort": "bogus"})
    assert r.status_code == 200 and A in r.text and B not in r.text
    assert B in (await client.get("/onions")).text
