import asyncio

from helpers import label, reach, seed_page
from torsearch.screenshot import queue
from torsearch.store import block_onion

A, B, C, D, E = (label(n) for n in range(1, 6))


async def claim(db):
    async with db.acquire() as c:
        return await queue.claim(c)


async def make_due(db, oid):
    async with db.acquire() as c:
        await c.execute("UPDATE screenshots SET next_attempt_at = now() - interval '1 second' WHERE onion_id = $1", oid)


async def test_claim_takes_new_sites_newest_first_skipping_mirrors_stale_and_blocked(db):
    a = await reach(db, A, hours_ago=1)
    await reach(db, B, f"hash-{A}")  # same front page as A: a mirror
    await reach(db, C, hours_ago=8 * 24)  # beyond the 7-day horizon
    d = await reach(db, D)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", d["id"])
    e = await reach(db, E)
    assert (await claim(db)).onion_id == e["id"]
    assert (await claim(db)).onion_id == a["id"]
    assert await claim(db) is None


async def test_concurrent_claims_never_take_the_same_onion(db):
    ids = {(await reach(db, x))["id"] for x in (A, B, C)}
    for _ in range(3):
        jobs = await asyncio.gather(*(claim(db) for _ in range(5)))
        taken = [j.onion_id for j in jobs if j]
        assert len(taken) == len(set(taken)) and set(taken) <= ids
        async with db.acquire() as c:
            assert await c.fetchval("SELECT max(attempts) FROM screenshots") <= 1
            await c.execute("DELETE FROM screenshots")


async def test_job_carries_label_attempt_and_front_page_text(db):
    await seed_page(db, A, title="Acme Market", text="escrow and listings")
    await reach(db, A)
    job = await claim(db)
    assert job.label == A and job.attempt == 1
    assert "Acme Market" in job.text and "escrow and listings" in job.text


async def test_claim_is_a_lease_and_failures_back_off_until_attempts_run_out(db):
    a = await reach(db, A)
    assert (await claim(db)).attempt == 1
    assert await claim(db) is None  # leased
    for attempt in (2, 3):
        async with db.acquire() as c:
            await queue.save_failure(c, a["id"], "timeout")
        assert await claim(db) is None  # backing off
        await make_due(db, a["id"])
        assert (await claim(db)).attempt == attempt
    async with db.acquire() as c:
        await queue.save_failure(c, a["id"], "timeout")
    await make_due(db, a["id"])
    assert await claim(db) is None
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT attempts, error, image FROM screenshots WHERE onion_id = $1", a["id"])
    assert row["attempts"] == queue.MAX_ATTEMPTS and row["error"] == "timeout" and row["image"] is None


async def test_a_taken_screenshot_is_kept_and_not_claimed_again(db):
    a = await reach(db, A)
    await claim(db)
    async with db.acquire() as c:
        await queue.save_failure(c, a["id"], "timeout")
    await make_due(db, a["id"])
    await claim(db)
    async with db.acquire() as c:
        await queue.save_shot(c, a["id"], b"full", b"thumb")
    await make_due(db, a["id"])
    assert await claim(db) is None
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT image, thumb, error, taken_at FROM screenshots WHERE onion_id = $1", a["id"])
    assert (row["image"], row["thumb"], row["error"]) == (b"full", b"thumb", None) and row["taken_at"]


def test_content_filter_catches_abuse_terms_as_words_only():
    for text in (
        "BEST CP FORUM", "I love CP", "Precious babies | Pedo", "LoliPorn", "PTHC 2026", "child  porn videos",
        "Children Porno", "kids-porn", "baby sex", "preteens", "hurtcore", "365CP", "CP4U videos",
    ):
        assert queue.content_filtered(text), text
    for text in (
        "cPanel login", "scp upload", "Encyclopedia", "Torpedo shop", "Counterfeits", "Bitcoin mixer",
        "NO CP!!! trusted links",
        "Children's books", "",
    ):
        assert not queue.content_filtered(text), text


async def test_purge_drops_taken_previews_the_filter_now_matches(db):
    await seed_page(db, A, title="Children Porno", text="videos")
    await seed_page(db, B, title="Library", text="books")
    a, b = await reach(db, A), await reach(db, B)
    async with db.acquire() as c:
        for oid in (a["id"], b["id"]):
            await c.execute("INSERT INTO screenshots(onion_id, image, thumb, attempts) VALUES ($1, 'x', 'y', 1)", oid)
        assert await queue.purge_filtered(c) == 1
        rows = {r["onion_id"]: r for r in await c.fetch("SELECT * FROM screenshots")}
    assert rows[a["id"]]["image"] is None and rows[a["id"]]["thumb"] is None
    assert rows[a["id"]]["error"] == queue.SKIPPED and rows[a["id"]]["attempts"] == queue.MAX_ATTEMPTS
    assert rows[b["id"]]["image"] == b"x"


async def test_skipped_onion_is_never_retried(db):
    a = await reach(db, A)
    await claim(db)
    async with db.acquire() as c:
        await queue.save_failure(c, a["id"], queue.SKIPPED, final=True)
    await make_due(db, a["id"])
    assert await claim(db) is None


async def test_blocking_an_onion_deletes_its_screenshot(db):
    a = await reach(db, A)
    await claim(db)
    async with db.acquire() as c:
        await queue.save_shot(c, a["id"], b"full", b"thumb")
        await block_onion(c, a["id"], "manual")
        assert await c.fetchval("SELECT count(*) FROM screenshots") == 0
