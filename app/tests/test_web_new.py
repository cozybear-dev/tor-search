from helpers import label, onion_id, reach, seed_page
from torsearch.blocklist import Blocklist
from torsearch.screenshot import queue
from torsearch.store import register_onions

A, B, C, D, E, F, G, H, I = (label(n) for n in range(1, 10))


async def shot(db, oid, *, image=None, thumb=None, error=None, attempts=1):
    async with db.acquire() as c:
        await c.execute(
            "INSERT INTO screenshots(onion_id, image, thumb, error, attempts) VALUES ($1, $2, $3, $4, $5)",
            oid, image, thumb, error, attempts,
        )


async def test_new_tab_shows_new_sites_and_hides_new_addresses_of_known_ones(db, client):
    await reach(db, A, hours_ago=48)  # a site known for two days
    await reach(db, B, f"hash-{A}")  # ... at a new address
    await reach(db, C)  # a new site
    await reach(db, D, f"hash-{C}")  # ... already mirrored
    await reach(db, E, hours_ago=30)  # new, but outside 24 hours
    await onion_id(db, F)  # discovered, never reached
    blocked = await reach(db, G)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", blocked["id"])
    body = (await client.get("/new")).text
    assert C in body and "+1 mirror<" in body
    assert not any(x in body for x in (A, B, D, E, F, G))
    assert "1 new site ·" in body and "1 hidden as mirrors of known sites" in body
    assert "1 new mirror folded in" in body and "1 discovered but not reached yet" in body

    wide = (await client.get("/new", params={"hours": 72})).text
    assert all(x in wide for x in (A, C, E)) and not any(x in wide for x in (B, D, G))
    assert '<option value="72" selected' in wide


async def test_card_shows_title_excerpt_language_and_where_it_was_found(db, client):
    async with db.acquire() as c:
        await register_onions(c, [(C, f"crawl:{A}", f"http://{A}.onion/links")], Blocklist())
    await seed_page(db, C, title="Fresh Market", text="escrow " * 100, lang="de")
    await reach(db, C)
    async with db.acquire() as c:
        await c.execute(
            "UPDATE onions SET first_seen = now() - interval '3 days', title = 'Fresh Market' WHERE address = $1", C,
        )
    body = (await client.get("/new")).text
    assert "Fresh Market" in body and "escrow escrow" in body and "escrow…</p>" in body and " · de" in body
    assert f'linked from <a href="/onion/{A}">' in body
    assert f'data-copy="{C}.onion"' in body and "found 3d ago" in body


async def test_screenshot_state_per_card(db, client):
    ready, _pending, failed, skipped = [await reach(db, x) for x in (C, D, E, H)]
    await shot(db, ready["id"], image=b"full", thumb=b"small")
    await shot(db, failed["id"], error="timeout", attempts=queue.MAX_ATTEMPTS)
    await shot(db, skipped["id"], error=queue.SKIPPED, attempts=queue.MAX_ATTEMPTS)
    body = (await client.get("/new")).text
    assert f'src="/screenshot/{C}?size=thumb"' in body and f'href="/screenshot/{C}"' in body
    assert "screenshot pending" in body
    assert "screenshot failed: timeout" in body
    assert "no screenshot (content filter)" in body


async def test_screenshot_route_serves_jpegs_and_404s_when_missing_or_blocked(db, client):
    c_row, d_row, i_row = [await reach(db, x) for x in (C, D, I)]
    await shot(db, c_row["id"], image=b"full", thumb=b"small")
    await shot(db, d_row["id"])  # claimed, not taken yet
    await shot(db, i_row["id"], image=b"full", thumb=b"small")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", i_row["id"])
    r = await client.get(f"/screenshot/{C}", params={"size": "thumb"})
    assert r.status_code == 200 and r.content == b"small"
    assert r.headers["content-type"] == "image/jpeg" and r.headers["x-content-type-options"] == "nosniff"
    assert (await client.get(f"/screenshot/{C}.onion")).content == b"full"
    for missing in (D, I, E, "nonsense"):
        assert (await client.get(f"/screenshot/{missing}")).status_code == 404


async def test_unknown_window_falls_back_to_a_day_and_nav_links_the_tab(client):
    body = (await client.get("/new", params={"hours": 5})).text
    assert '<option value="24" selected' in body and "No new sites" in body
    assert 'href="/new"' in (await client.get("/")).text
