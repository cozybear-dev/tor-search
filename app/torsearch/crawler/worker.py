import asyncio
import logging
from collections import deque
from urllib.parse import urlsplit

from torsearch.config import Settings, get_settings
from torsearch.crawler.frontier import LEASE, claim_onion, finish_onion, load_frontier
from torsearch.crawler.pipeline import OnionCtx, process_page
from torsearch.db import create_pool
from torsearch.fetch import Fetcher, FetchSession
from torsearch.hashing import favicon_hash
from torsearch.onion import label_of, root_url
from torsearch.service import (
    blocklist_cache, build_fetcher, install_stop_handlers, sleep_or_stop, watchlist_cache,
)
from torsearch.store import register_onions

log = logging.getLogger(__name__)

# Leave headroom under the lease (I1) so a hung/slow crawl can never outlive it and get
# claimed by a second worker while the first is still finishing up.
CRAWL_TIMEOUT = LEASE.total_seconds() - 300

SKIP_SUFFIXES = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".css", ".js", ".json",
    ".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".pdf", ".doc", ".docx", ".xls",
    ".xlsx", ".mp4", ".mp3", ".avi", ".mkv", ".mov", ".webm", ".wav", ".exe", ".msi", ".apk",
    ".iso", ".bin", ".dmg", ".woff", ".woff2", ".ttf", ".eot",
)


def crawlable(url: str) -> bool:
    return not urlsplit(url).path.lower().endswith(SKIP_SUFFIXES)


async def crawl_onion(
    pool, fetcher: Fetcher, onion: OnionCtx, *, settings: Settings, blocklist, watchlists,
    stop: asyncio.Event | None = None,
) -> bool:
    root = root_url(onion.label)
    async with pool.acquire() as conn:
        stored, entry = await load_frontier(conn, onion.id, settings.max_pages_per_onion)
    # Novelty first: pages never fetched before (including known deep links other onions
    # point at) go ahead of already-stored ones, so successive recrawls work through a
    # site larger than max_pages_per_onion instead of re-fetching the same BFS prefix.
    fresh: deque[tuple[str, int]] = deque([(root, 0)])
    stale: deque[tuple[str, int]] = deque()
    seen = {root}
    for url in entry:
        if url not in seen and label_of(url) == onion.label and crawlable(url):
            seen.add(url)
            fresh.append((url, 1))
    fetched = 0
    favicon_url = None
    stopped = False
    async with fetcher.session(onion.label) as session:
        while (fresh or stale) and fetched < settings.max_pages_per_onion:
            if stop is not None and stop.is_set():
                # Shutdown requested mid-crawl (M6): stop fetching further pages so the
                # worker can exit - and finish_onion release the lease - well within
                # Docker's stop grace period instead of ploughing through the queue.
                stopped = True
                break
            url, depth = (fresh or stale).popleft()
            res = await session.get(url)
            fetched += 1
            if depth == 0 and not res.reachable:
                return False
            if res.redirect_to:
                target = label_of(res.redirect_to)
                if target and target != onion.label:
                    async with pool.acquire() as conn:
                        await register_onions(conn, [(target, f"redirect:{onion.label}", url)], blocklist)
                continue
            if res.error or res.status is None or not 200 <= res.status < 300:
                continue
            try:
                async with pool.acquire() as conn:
                    out = await process_page(
                        conn, onion, url, depth, res, blocklist=blocklist, watchlists=watchlists,
                        store_raw_html=settings.store_raw_html, hub_threshold=settings.hub_threshold,
                    )
            except Exception:
                log.exception("failed to process %s", url)
                continue
            if out.blocked:
                return True
            if depth == 0:
                favicon_url = out.favicon_url
            if depth < settings.max_depth:
                for link in out.internal_links:
                    if link not in seen and crawlable(link) and len(seen) < settings.max_pages_per_onion * 4:
                        seen.add(link)
                        (stale if link in stored else fresh).append((link, depth + 1))
            if (fresh or stale) and settings.politeness_delay:
                await asyncio.sleep(settings.politeness_delay)
        if not stopped:
            try:
                await _store_favicon(pool, session, onion, favicon_url or root + "favicon.ico")
            except Exception:
                # M11: a favicon-storage failure must not turn a reachable crawl into
                # reachable=False - the pages were already fetched and stored fine.
                log.exception("failed to store favicon for %s", onion.label)
    return True


async def _store_favicon(pool, session: FetchSession, onion: OnionCtx, icon_url: str) -> None:
    if label_of(icon_url) != onion.label:
        return
    res = await session.get(icon_url, allow_types=None, max_bytes=200_000)
    if res.error or res.status != 200 or not res.body or res.content_type.startswith("text/"):
        return
    async with pool.acquire() as conn:
        await conn.execute("UPDATE onions SET favicon_hash = $2 WHERE id = $1", onion.id, favicon_hash(res.body))


async def _release_lease(pool, onion_id: int) -> None:
    try:
        async with pool.acquire() as conn:
            await conn.execute("UPDATE onions SET locked_until = NULL WHERE id = $1", onion_id)
    except Exception:
        log.exception("failed to release lease for onion %s", onion_id)


async def worker_loop(
    pool, fetcher: Fetcher, settings: Settings, bl_cache, wl_cache, stop: asyncio.Event,
    *, crawl_timeout: float = CRAWL_TIMEOUT,
) -> None:
    while not stop.is_set():
        try:
            async with pool.acquire() as conn:
                onion = await claim_onion(conn)
        except Exception:
            # I1: a transient DB error here (Postgres restart, connection reset, pool
            # exhaustion) must not kill the worker - the lease this worker doesn't hold
            # yet needs nothing released; just back off and try again.
            log.exception("claim failed")
            await sleep_or_stop(stop, 15)
            continue
        if onion is None:
            await sleep_or_stop(stop, 10)
            continue
        reachable = False
        try:
            async with asyncio.timeout(crawl_timeout):
                reachable = await crawl_onion(
                    pool, fetcher, onion, settings=settings,
                    blocklist=await bl_cache.get(), watchlists=await wl_cache.get(), stop=stop,
                )
        except asyncio.CancelledError:
            # Shutdown/cancellation mid-crawl (M6): release the lease instead of leaving
            # it held for up to LEASE, then honour the cancellation.
            await _release_lease(pool, onion.id)
            raise
        except Exception:
            # I1: covers both a crawl_onion bug/DB error and asyncio.timeout firing
            # because the crawl ran long enough to risk outliving the lease.
            log.exception("crawl of %s failed", onion.label)
        try:
            async with pool.acquire() as conn:
                await finish_onion(conn, onion.id, reachable=reachable)
        except Exception:
            # The lease isn't released here, but it expires after LEASE regardless.
            log.exception("finish of %s failed; lease expires in %s", onion.label, LEASE)
        log.info("crawled %s reachable=%s", onion.label, reachable)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=settings.crawler_concurrency + 5)
    fetcher = build_fetcher(settings)
    bl_cache, wl_cache = blocklist_cache(pool), watchlist_cache(pool)
    stop = asyncio.Event()
    install_stop_handlers(stop)
    log.info("crawler starting with %d workers", settings.crawler_concurrency)
    await asyncio.gather(*(
        worker_loop(pool, fetcher, settings, bl_cache, wl_cache, stop)
        for _ in range(settings.crawler_concurrency)
    ))
    await pool.close()
