"""Plumbing shared by the long-running services (crawler, monitor, seeder)."""
import asyncio
import signal

from torsearch.blocklist import load_blocklist
from torsearch.cache import TTLCache
from torsearch.config import Settings
from torsearch.fetch import Fetcher
from torsearch.tor_pool import TorPool
from torsearch.watchlists import load_watchlists


def install_stop_handlers(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)


async def sleep_or_stop(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        pass


def blocklist_cache(pool, ttl: float = 300) -> TTLCache:
    async def load():
        async with pool.acquire() as conn:
            return await load_blocklist(conn)
    return TTLCache(load, ttl=ttl)


def watchlist_cache(pool, ttl: float = 60) -> TTLCache:
    async def load():
        async with pool.acquire() as conn:
            return await load_watchlists(conn)
    return TTLCache(load, ttl=ttl)


def build_fetcher(settings: Settings, *, timeout: float | None = None, max_bytes: int | None = None) -> Fetcher:
    return Fetcher(
        TorPool.from_setting(settings.tor_instances),
        timeout=timeout or settings.fetch_timeout,
        max_bytes=max_bytes or settings.max_page_bytes,
        user_agent=settings.user_agent,
    )
