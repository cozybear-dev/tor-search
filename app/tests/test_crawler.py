import asyncio
from datetime import timedelta

import httpx

from helpers import label, make_fetcher, onion_id
from torsearch.blocklist import Blocklist
from torsearch.cache import TTLCache
from torsearch.config import Settings
from torsearch.crawler.frontier import claim_onion, finish_onion, load_frontier
from torsearch.crawler.pipeline import OnionCtx
from torsearch.crawler.worker import crawl_onion, crawlable, worker_loop
from torsearch.store import link_path, upsert_page
import torsearch.crawler.worker as worker_mod

A, B, C = label(1), label(2), label(3)
BASE = f"http://{A}.onion"
SETTINGS = Settings(max_pages_per_onion=10, max_depth=3, politeness_delay=0, store_raw_html=True, hub_threshold=20)


def site(pages: dict[str, httpx.Response], requested: list[str]):
    def handler(req: httpx.Request) -> httpx.Response:
        requested.append(req.url.path)
        return pages.get(req.url.path, httpx.Response(404, headers={"content-type": "text/html"}, content=b"nf"))
    return handler


def html(body: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, content=body.encode())


async def crawl(db, handler, settings=SETTINGS, max_bytes=10_000):
    onion = OnionCtx(await onion_id(db, A), A, False)
    reachable = await crawl_onion(
        db, make_fetcher(handler, max_bytes=max_bytes), onion,
        settings=settings, blocklist=Blocklist(), watchlists=[],
    )
    return onion, reachable


async def page_urls(db) -> set[str]:
    async with db.acquire() as c:
        return {r["url"] for r in await c.fetch("SELECT url FROM pages")}


def test_crawlable_skips_binary_suffixes():
    assert crawlable(f"{BASE}/a/b.html") and crawlable(f"{BASE}/")
    assert not crawlable(f"{BASE}/x.JPG") and not crawlable(f"{BASE}/f.zip")


async def test_crawl_onion_stores_pages_discovers_onions_and_hashes_favicon(db):
    requested: list[str] = []
    pages = {
        "/": html(f"<title>Root</title><a href='/about'>a</a><a href='/img.png'>i</a>"
                  f"<a href='http://{B}.onion/'>b</a>"),
        "/about": html("<title>About</title> about us"),
        "/favicon.ico": httpx.Response(200, headers={"content-type": "image/x-icon"}, content=b"\x00\x00\x01"),
    }
    onion, reachable = await crawl(db, site(pages, requested))
    assert reachable
    assert "/img.png" not in requested
    assert await page_urls(db) == {f"{BASE}/", f"{BASE}/about"}
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 1
        assert await c.fetchval("SELECT favicon_hash FROM onions WHERE id = $1", onion.id) is not None


async def test_url_variants_collapse_to_one_page(db):
    pages = {
        "/": html(f"<a href='/about'>1</a><a href='/about#x'>2</a><a href='http://WWW.{A.upper()}.onion:80/about'>3</a>"),
        "/about": html("about"),
    }
    requested: list[str] = []
    await crawl(db, site(pages, requested))
    assert requested.count("/about") == 1
    assert await page_urls(db) == {f"{BASE}/", f"{BASE}/about"}


async def test_oversized_page_is_not_stored(db):
    pages = {"/": html("<title>big</title>" + "x" * 5000)}
    _, reachable = await crawl(db, site(pages, []), max_bytes=1000)
    assert reachable
    assert await page_urls(db) == set()


async def test_max_pages_limit_is_respected(db):
    links = "".join(f"<a href='/p{i}'>p</a>" for i in range(30))
    pages = {"/": html(links), **{f"/p{i}": html(f"page {i}") for i in range(30)}}
    requested: list[str] = []
    settings = SETTINGS.model_copy(update={"max_pages_per_onion": 5})
    await crawl(db, site(pages, requested), settings=settings)
    assert len([p for p in requested if p != "/favicon.ico"]) == 5


async def test_cross_onion_root_redirect_registers_target(db):
    pages = {"/": httpx.Response(302, headers={"location": f"http://{C}.onion/"})}
    _, reachable = await crawl(db, site(pages, []))
    assert reachable
    async with db.acquire() as c:
        assert await c.fetchval(
            "SELECT source FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE o.address = $1", C
        ) == f"redirect:{A}"


async def test_unreachable_root_reschedules_and_releases_lock(db):
    def handler(req):
        raise httpx.ConnectTimeout("down")
    await onion_id(db, A)
    async with db.acquire() as c:
        onion = await claim_onion(c)
    reachable = await crawl_onion(
        db, make_fetcher(handler), onion, settings=SETTINGS, blocklist=Blocklist(), watchlists=[]
    )
    assert reachable is False
    async with db.acquire() as c:
        await finish_onion(c, onion.id, reachable=False)
        row = await c.fetchrow(
            "SELECT status, locked_until, next_crawl_at - now() AS wait FROM onions WHERE id = $1", onion.id
        )
    assert row["status"] == "unknown" and row["locked_until"] is None
    assert timedelta(hours=5) < row["wait"] <= timedelta(hours=6)


async def test_claim_order_and_exclusions(db):
    ids = {n: await onion_id(db, label(n)) for n in (1, 2, 3, 4, 5, 6, 7, 8)}
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET is_hub = true WHERE id = $1", ids[2])
        await c.execute("UPDATE onions SET reliability = 0.9 WHERE id = $1", ids[3])
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", ids[4])
        await c.execute("UPDATE onions SET status = 'dead' WHERE id = $1", ids[5])
        await c.execute("UPDATE onions SET next_crawl_at = now() + interval '1 day' WHERE id = $1", ids[6])
        # I6: a 'down' onion is claimable while fresh (< 24h), but not once it has been
        # down for longer than that - the monitor owns long-down onions from then on.
        # reliability=0.5 (between ids[3]'s 0.9 and the 0 default) makes the claim order
        # deterministic regardless of the next_crawl_at tie-break with ids[1].
        await c.execute(
            "UPDATE onions SET status = 'down', down_since = now() - interval '2 hours', reliability = 0.5 "
            "WHERE id = $1", ids[7],
        )
        await c.execute(
            "UPDATE onions SET status = 'down', down_since = now() - interval '25 hours' WHERE id = $1", ids[8]
        )
        claimed = [await claim_onion(c) for _ in range(5)]
    assert [o.id if o else None for o in claimed] == [ids[2], ids[3], ids[7], ids[1], None]


def caches():
    async def bl():
        return Blocklist()

    async def wl():
        return []

    return TTLCache(bl), TTLCache(wl)


async def test_claim_error_is_logged_and_worker_loop_continues(db, monkeypatch):
    # I1: a transient DB error out of claim_onion must not kill the worker.
    await onion_id(db, A)
    calls = {"n": 0}
    real_claim = worker_mod.claim_onion

    async def flaky_claim(conn):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient db error")
        return await real_claim(conn)

    monkeypatch.setattr(worker_mod, "claim_onion", flaky_claim)

    sleeps = []

    async def fast_sleep(stop, seconds):
        sleeps.append(seconds)
        if seconds == 10:  # reached "no due onion" after the claimed one finished
            stop.set()

    monkeypatch.setattr(worker_mod, "sleep_or_stop", fast_sleep)

    stop = asyncio.Event()
    bl_cache, wl_cache = caches()
    fetcher = make_fetcher(lambda req: html("<title>ok</title>"))
    await worker_loop(db, fetcher, SETTINGS, bl_cache, wl_cache, stop)

    assert calls["n"] >= 2  # the loop survived the failure and kept claiming
    assert 15 in sleeps  # the guarded except path slept/backed off after the failure
    async with db.acquire() as c:
        assert await c.fetchval("SELECT last_crawled FROM onions WHERE address = $1", A) is not None


async def test_finish_error_is_logged_and_worker_loop_continues(db, monkeypatch):
    # I1: a transient DB error out of finish_onion must not kill the worker, and the
    # worker must go on to claim and finish the next due onion.
    await onion_id(db, A)
    await onion_id(db, B)
    calls = {"n": 0}
    real_finish = worker_mod.finish_onion

    async def flaky_finish(conn, onion_id_, *, reachable):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient db error")
        return await real_finish(conn, onion_id_, reachable=reachable)

    monkeypatch.setattr(worker_mod, "finish_onion", flaky_finish)

    async def fast_sleep(stop, seconds):
        if seconds == 10:
            stop.set()

    monkeypatch.setattr(worker_mod, "sleep_or_stop", fast_sleep)

    stop = asyncio.Event()
    bl_cache, wl_cache = caches()
    fetcher = make_fetcher(lambda req: html("<title>ok</title>"))
    await worker_loop(db, fetcher, SETTINGS, bl_cache, wl_cache, stop)

    assert calls["n"] == 2
    async with db.acquire() as c:
        crawled = {r["address"] for r in await c.fetch(
            "SELECT address FROM onions WHERE last_crawled IS NOT NULL"
        )}
    # the second onion (whose finish_onion call succeeded) must have been processed
    assert crawled  # at least one onion made it all the way through


async def test_crawl_is_bounded_by_a_timeout_shorter_than_the_lease(db, monkeypatch):
    # I1: crawl_onion must not be able to outlive the 30-minute lease. worker_loop
    # bounds it with asyncio.timeout(crawl_timeout); here crawl_timeout is set tiny and
    # crawl_onion is patched to hang, so the timeout - not the (real) fetch stack - is
    # what has to save us.
    oid = await onion_id(db, A)

    async def hanging_crawl(*a, **kw):
        await asyncio.sleep(10)
        return True  # pragma: no cover

    monkeypatch.setattr(worker_mod, "crawl_onion", hanging_crawl)

    async def fast_sleep(stop, seconds):
        if seconds == 10:
            stop.set()

    monkeypatch.setattr(worker_mod, "sleep_or_stop", fast_sleep)

    stop = asyncio.Event()
    bl_cache, wl_cache = caches()
    fetcher = make_fetcher(lambda req: html("<title>ok</title>"))
    await asyncio.wait_for(
        worker_loop(db, fetcher, SETTINGS, bl_cache, wl_cache, stop, crawl_timeout=0.05), timeout=5
    )

    async with db.acquire() as c:
        row = await c.fetchrow("SELECT locked_until, last_crawled, status FROM onions WHERE id = $1", oid)
    # finish_onion still ran (with reachable=False) after the timeout, releasing the lock.
    assert row["locked_until"] is None
    assert row["last_crawled"] is None  # never counted as a successful crawl


async def test_cancellation_mid_crawl_releases_the_lease(db, monkeypatch):
    # M6: cancelling the worker task (as shutdown eventually does) while a crawl is in
    # flight must release that onion's lease instead of leaving it held.
    oid = await onion_id(db, A)

    async def hanging_crawl(*a, **kw):
        await asyncio.sleep(10)
        return True  # pragma: no cover

    monkeypatch.setattr(worker_mod, "crawl_onion", hanging_crawl)

    stop = asyncio.Event()
    bl_cache, wl_cache = caches()
    fetcher = make_fetcher(lambda req: html("<title>ok</title>"))
    task = asyncio.ensure_future(worker_loop(db, fetcher, SETTINGS, bl_cache, wl_cache, stop))
    async with db.acquire() as c:
        for _ in range(100):
            if await c.fetchval("SELECT locked_until FROM onions WHERE id = $1", oid) is not None:
                break
            await asyncio.sleep(0.01)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    async with db.acquire() as c:
        assert await c.fetchval("SELECT locked_until FROM onions WHERE id = $1", oid) is None


async def test_favicon_storage_failure_does_not_mark_reachable_false(db, monkeypatch):
    # M11: a DB error while storing the favicon must not turn a reachable crawl into
    # reachable=False.
    pages = {"/": html("<title>ok</title>")}

    async def boom(*a, **kw):
        raise RuntimeError("db exploded")

    monkeypatch.setattr(worker_mod, "_store_favicon", boom)
    onion, reachable = await crawl(db, site(pages, []))
    assert reachable is True


async def test_finish_success_marks_up_and_uses_hub_interval(db):
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET is_hub = true, status = 'down', down_since = now() WHERE id = $1", oid)
        await finish_onion(c, oid, reachable=True)
        row = await c.fetchrow(
            "SELECT status, down_since, last_crawled, next_crawl_at - now() AS wait FROM onions WHERE id = $1", oid
        )
    assert row["status"] == "up" and row["down_since"] is None and row["last_crawled"] is not None
    assert timedelta(hours=23) < row["wait"] <= timedelta(days=1)


async def link_in(db, *urls: str, from_pages: int = 1) -> None:
    """Record inbound links to `urls` from `from_pages` pages on onion C."""
    cid, aid = await onion_id(db, C), await onion_id(db, A)
    async with db.acquire() as c:
        for i in range(from_pages):
            page_id, _ = await upsert_page(c, cid, f"http://{C}.onion/src{i}", 0)
            await c.executemany(
                "INSERT INTO links(from_page_id, to_onion_id, to_path) VALUES ($1, $2, $3)",
                [(page_id, aid, link_path(u, A)) for u in urls],
            )


def non_favicon(requested: list[str]) -> list[str]:
    return [p for p in requested if p != "/favicon.ico"]


async def test_load_frontier_returns_unfetched_inbound_urls_most_linked_first(db):
    await link_in(db, f"{BASE}/popular", f"{BASE}/done", from_pages=3)
    await link_in(db, f"{BASE}/rare")
    aid = await onion_id(db, A)
    async with db.acquire() as c:
        await upsert_page(c, aid, f"{BASE}/done", 1)
        fetched, entry = await load_frontier(c, aid, 10)
        assert fetched == {f"{BASE}/done"}
        assert entry == [f"{BASE}/popular", f"{BASE}/rare"]
        assert (await load_frontier(c, aid, 1))[1] == [f"{BASE}/popular"]


async def test_load_frontier_returns_links_off_the_http_origin_whole(db):
    """A link to https or another port is stored as its whole URL, and comes back unchanged."""
    other = [f"https://{A}.onion/secure", f"http://{A}.onion:8080/alt"]
    await link_in(db, f"{BASE}/plain", *other)
    aid = await onion_id(db, A)
    async with db.acquire() as c:
        stored = {r["to_path"] for r in await c.fetch("SELECT to_path FROM links")}
        assert stored == {"/plain", *other}
        assert sorted((await load_frontier(c, aid, 10))[1]) == sorted([f"{BASE}/plain", *other])


async def test_recrawl_fetches_unfetched_pages_before_stored_ones(db):
    links = "".join(f"<a href='/p{i}'>p</a>" for i in range(20))
    pages = {"/": html(links), **{f"/p{i}": html(f"page {i}") for i in range(20)}}
    first: list[str] = []
    await crawl(db, site(pages, first))
    stored = await page_urls(db)
    assert len(stored) == 10
    second: list[str] = []
    await crawl(db, site(pages, second))
    fetched = non_favicon(second)
    assert fetched[0] == "/"
    assert not {f"{BASE}{p}" for p in fetched[1:]} & stored
    assert len(await page_urls(db)) == 19  # root + 9 new pages per crawl


async def test_known_deep_inbound_url_is_crawled_when_root_is_not_ok(db):
    await link_in(db, f"{BASE}/deep/x", f"http://{B}.onion/elsewhere", f"{BASE}/file.zip")
    pages = {
        "/": httpx.Response(404, headers={"content-type": "text/html"}, content=b"nope"),
        "/deep/x": html("<title>deep</title><a href='/deep/y'>y</a>"),
        "/deep/y": html("<title>y</title>"),
    }
    requested: list[str] = []
    _, reachable = await crawl(db, site(pages, requested))
    assert reachable
    assert non_favicon(requested) == ["/", "/deep/x", "/deep/y"]
    assert await page_urls(db) >= {f"{BASE}/deep/x", f"{BASE}/deep/y"}


async def test_unreachable_root_ignores_known_entry_urls(db):
    await link_in(db, f"{BASE}/deep/x")
    requested: list[str] = []

    def handler(req):
        requested.append(req.url.path)
        raise httpx.ConnectTimeout("down")

    _, reachable = await crawl(db, handler)
    assert reachable is False
    assert requested == ["/"]
