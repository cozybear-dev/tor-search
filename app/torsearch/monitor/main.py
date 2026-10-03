import asyncio
import logging

from torsearch.config import Settings, get_settings
from torsearch.db import create_pool
from torsearch.fetch import Fetcher
from torsearch.monitor.prober import claim_due, probe_onion, record_probe
from torsearch.monitor.rollup import prune_probes, recompute_reliability, refresh_entity_stats, rollup_uptime
from torsearch.service import build_fetcher, install_stop_handlers, sleep_or_stop

log = logging.getLogger(__name__)
MAINTENANCE_INTERVAL = 3600
ENTITY_STATS_INTERVAL = 300  # how far the Entities list may lag new sightings


async def probe_loop(pool, fetcher: Fetcher, concurrency: int, stop: asyncio.Event) -> None:
    sem = asyncio.Semaphore(concurrency)

    async def one(onion_id: int, label: str) -> None:
        async with sem:
            try:
                outcome = await probe_onion(fetcher, label)
                async with pool.acquire() as conn:
                    await record_probe(conn, onion_id, outcome)
            except Exception:
                log.exception("probe of %s failed", label)

    while not stop.is_set():
        try:
            async with pool.acquire() as conn:
                due = await claim_due(conn, concurrency * 4)
        except Exception:
            log.exception("claim_due failed")
            await sleep_or_stop(stop, 15)
            continue
        if not due:
            await sleep_or_stop(stop, 15)
            continue
        await asyncio.gather(*(one(oid, label) for oid, label in due))
        log.info("probed %d onions", len(due))


async def maintenance_loop(pool, settings: Settings, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            async with pool.acquire() as conn:
                await rollup_uptime(conn)
                scored = await recompute_reliability(conn)
                pruned = await prune_probes(conn, settings.probe_retention_days)
            log.info("maintenance: rescored %d onions, pruned %d probes", scored, pruned)
        except Exception:
            log.exception("maintenance failed")
        await sleep_or_stop(stop, MAINTENANCE_INTERVAL)


async def entity_stats_loop(pool, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            async with pool.acquire() as conn:
                await refresh_entity_stats(conn)
        except Exception:
            log.exception("entity stats refresh failed")
        await sleep_or_stop(stop, ENTITY_STATS_INTERVAL)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=min(settings.probe_concurrency, 50) + 5)
    fetcher = build_fetcher(settings, timeout=settings.probe_timeout, max_bytes=65536)
    stop = asyncio.Event()
    install_stop_handlers(stop)
    log.info("monitor starting (concurrency %d)", settings.probe_concurrency)
    await asyncio.gather(
        probe_loop(pool, fetcher, settings.probe_concurrency, stop),
        maintenance_loop(pool, settings, stop),
        entity_stats_loop(pool, stop),
    )
    await pool.close()
