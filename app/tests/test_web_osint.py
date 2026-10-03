from helpers import label, seed_page
from torsearch.monitor.rollup import refresh_entity_stats

A, B = label(1), label(2)


async def _refresh(db):
    async with db.acquire() as c:
        await refresh_entity_stats(c)


async def _sighting(db, page_id, kind, value, meta=None):
    async with db.acquire() as c:
        oid = await c.fetchval("SELECT onion_id FROM pages WHERE id = $1", page_id)
        eid = await c.fetchval(
            "INSERT INTO entities(kind, value) VALUES ($1, $2) ON CONFLICT (kind, value) DO UPDATE SET value = EXCLUDED.value RETURNING id",
            kind, value,
        )
        await c.execute(
            "INSERT INTO entity_sightings(entity_id, onion_id, page_id, meta) VALUES ($1, $2, $3, $4)",
            eid, oid, page_id, meta or {},
        )
        return eid


async def test_entities_list_filter_and_detail(db, client):
    _, pa, _ = await seed_page(db, A, title="Shop A")
    _, pb, _ = await seed_page(db, B, title="Shop B")
    eid = await _sighting(db, pa, "btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    await _sighting(db, pb, "btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    await _sighting(db, pb, "email", "ops@x.example.com")
    await _refresh(db)
    r = await client.get("/entities", params={"kind": "btc"})
    assert r.status_code == 200 and "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in r.text and "ops@x" not in r.text
    r = await client.get("/entities", params={"q": "ops@"})
    assert "ops@x.example.com" in r.text
    detail = await client.get(f"/entity/{eid}")
    assert detail.status_code == 200 and A in detail.text and B in detail.text
    assert (await client.get("/entity/999999")).status_code == 404


async def test_watchlist_create_backfills_and_alerts_flow(db, client):
    await seed_page(db, A, title="Leak", text="Acme Corp employee database for sale")
    r = await client.post("/watchlists", data={"name": "acme", "kind": "keyword", "pattern": "acme corp"})
    assert r.status_code == 303
    alerts = await client.get("/alerts")
    assert alerts.status_code == 200 and "acme" in alerts.text and A in alerts.text
    assert 'class="badge"' in alerts.text
    assert (await client.post("/alerts/seen")).status_code == 303
    assert 'class="badge"' not in (await client.get("/alerts")).text


async def test_fts_watchlist_backfill(db, client):
    await seed_page(db, A, text="ransomware negotiations portal")
    await client.post("/watchlists", data={"name": "rw", "kind": "fts", "pattern": "ransomware portal"})
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM alerts") == 1


async def test_watchlist_validation_errors(client):
    r = await client.post("/watchlists", data={"name": "bad", "kind": "regex", "pattern": "([unclosed"})
    assert r.status_code == 400 and "Invalid regex" in r.text
    r = await client.post("/watchlists", data={"name": "", "kind": "keyword", "pattern": "x"})
    assert r.status_code == 400
    r = await client.post("/watchlists", data={"name": "x", "kind": "sql", "pattern": "x"})
    assert r.status_code == 400


async def test_watchlist_delete(db, client):
    await client.post("/watchlists", data={"name": "tmp", "kind": "keyword", "pattern": "zzz"})
    async with db.acquire() as c:
        wid = await c.fetchval("SELECT id FROM watchlists WHERE name = 'tmp'")
    assert (await client.post(f"/watchlists/{wid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM watchlists") == 0


async def test_mirror_groups_page(db, client):
    a, _, _ = await seed_page(db, A, title="Clone")
    b, _, _ = await seed_page(db, B, title="Clone")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET root_content_hash = 'h', favicon_hash = 42 WHERE id = ANY($1::bigint[])", [a, b])
    r = await client.get("/mirrors")
    assert r.status_code == 200 and A in r.text and B in r.text and "42" in r.text


async def test_magnet_names_sizes_and_social_profile_links(db, client):
    ih = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a"
    _, pa, _ = await seed_page(db, A, title="Tracker A")
    _, pb, _ = await seed_page(db, B, title="Tracker B")
    mid = await _sighting(db, pa, "magnet", ih, {"name": "Corp Leak 2026", "size": 1073741824,
                                                 "trackers": ["udp://tracker.example:1337"]})
    await _sighting(db, pb, "magnet", ih, {"name": "Totally Legit Movie"})
    xid = await _sighting(db, pa, "x", "opsteam")
    await _refresh(db)
    listing = await client.get("/entities", params={"kind": "magnet"})
    assert ih in listing.text and ("Corp Leak 2026" in listing.text or "Totally Legit Movie" in listing.text)
    detail = await client.get(f"/entity/{mid}")
    assert "Corp Leak 2026" in detail.text and "Totally Legit Movie" in detail.text
    assert "1.0 GiB" in detail.text and "udp://tracker.example:1337" in detail.text
    assert f"magnet:?xt=urn:btih:{ih}" in detail.text
    onion = await client.get(f"/onion/{A}")
    assert "Corp Leak 2026" in onion.text
    x = await client.get(f"/entity/{xid}")
    assert 'href="https://x.com/opsteam"' in x.text and "<th>Context</th>" not in x.text
    ipid = await _sighting(db, pb, "ip", "93.184.216.34", {"in": "header:x-real-ip"})
    assert "in header:x-real-ip" in (await client.get(f"/entity/{ipid}")).text


async def test_onion_page_counts_distinct_onions_per_entity(db, client):
    _, a1, _ = await seed_page(db, A, path="/")
    _, a2, _ = await seed_page(db, A, path="/about")
    _, b1, _ = await seed_page(db, B)
    for pid in (a1, a2, b1):
        await _sighting(db, pid, "email", "shared@example.com")
    await _sighting(db, a1, "email", "only-a@example.com")
    body = (await client.get(f"/onion/{A}")).text
    assert "<code>shared@example.com</code></a></td><td>2</td>" in body
    assert "<code>only-a@example.com</code></a></td><td>1</td>" in body


async def test_entities_list_ranks_by_onions_as_of_the_last_refresh(db, client):
    _, pa, _ = await seed_page(db, A)
    _, pb, _ = await seed_page(db, B)
    await _sighting(db, pa, "email", "one@x.example.com")
    for pid in (pa, pb):
        await _sighting(db, pid, "email", "two@x.example.com")
    await _refresh(db)
    body = (await client.get("/entities")).text
    assert body.index("two@x.example.com") < body.index("one@x.example.com")
    assert "<code>two@x.example.com</code></a></td><td>2</td>" in body
    await _sighting(db, pb, "email", "late@x.example.com")
    assert "late@x.example.com" not in (await client.get("/entities")).text
    await _refresh(db)
    assert "late@x.example.com" in (await client.get("/entities")).text


async def test_mirror_group_lists_its_first_members(db, client, monkeypatch):
    from torsearch.web import queries

    monkeypatch.setattr(queries, "MIRROR_MEMBERS_SHOWN", 2)
    ids = [(await seed_page(db, label(n), title="Clone"))[0] for n in (1, 2, 3)]
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET favicon_hash = 7 WHERE id = ANY($1::bigint[])", ids)
    body = (await client.get("/mirrors")).text
    assert label(1) in body and label(2) in body and label(3) not in body and "and 1 more" in body


async def test_alert_badge_count_is_capped(db, client, monkeypatch):
    from torsearch.web import deps

    monkeypatch.setattr(deps, "UNSEEN_ALERTS_CAP", 2)
    for path in ("/a", "/b", "/c"):
        await seed_page(db, A, path=path, text="Acme Corp leak")
    await client.post("/watchlists", data={"name": "acme", "kind": "keyword", "pattern": "acme corp"})
    assert '<span class="badge">2+</span>' in (await client.get("/alerts")).text
