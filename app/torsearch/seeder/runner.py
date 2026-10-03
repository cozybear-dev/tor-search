import asyncio
import logging
from datetime import timedelta

from torsearch.config import get_settings, split_csv
from torsearch.db import create_pool
from torsearch.monitor.rollup import refresh_source_counts
from torsearch.seeder.base import SeedContext
from torsearch.seeder.blocklists import refresh_blocklists
from torsearch.seeder.catalog import default_sources
from torsearch.service import blocklist_cache, build_fetcher, install_stop_handlers, sleep_or_stop
from torsearch.store import register_onions

log = logging.getLogger(__name__)
BLOCKLIST_JOB = "blocklists"
BLOCKLIST_INTERVAL = timedelta(days=1)
CYCLE_SECONDS = 60


async def _record(conn, name: str, found: int, error: str | None) -> None:
    await conn.execute(
        "INSERT INTO seed_runs(source, last_run, found, error) VALUES ($1, now(), $2, $3) "
        "ON CONFLICT (source) DO UPDATE SET last_run = now(), found = $2, error = $3",
        name, found, error,
    )


async def run_source(pool, source, ctx: SeedContext, blocklist) -> int:
    error = None
    try:
        candidates = await source.harvest(ctx)
    except Exception as exc:
        log.exception("source %s failed", source.name)
        candidates, error = [], f"{type(exc).__name__}: {exc}"[:500]
    async with pool.acquire() as conn:
        new = await register_onions(conn, [(c.label, c.source, c.ref) for c in candidates], blocklist)
        await _record(conn, source.name, len(candidates), error)
        await refresh_source_counts(conn)
    log.info("source %s: %d candidates, %d new onions", source.name, len(candidates), new)
    return new


async def _last_runs(conn) -> tuple[dict, object]:
    rows = await conn.fetch("SELECT source, last_run FROM seed_runs")
    return {r["source"]: r["last_run"] for r in rows}, await conn.fetchval("SELECT now()")


async def due_sources(conn, sources) -> list:
    last, now = await _last_runs(conn)
    return [s for s in sources if s.name not in last or now - last[s.name] >= s.interval]


class Seeder:
    def __init__(self, pool, ctx: SeedContext, sources, bl_cache):
        self.pool, self.ctx, self.sources, self.bl_cache = pool, ctx, sources, bl_cache
        self.running: dict[str, asyncio.Task] = {}

    async def cycle(self) -> list[asyncio.Task]:
        async with self.pool.acquire() as conn:
            last, now = await _last_runs(conn)
        if BLOCKLIST_JOB not in last or now - last[BLOCKLIST_JOB] >= BLOCKLIST_INTERVAL:
            blocklist = await refresh_blocklists(
                self.pool, self.ctx.fetcher, split_csv(self.ctx.settings.blocklist_sources)
            )
            async with self.pool.acquire() as conn:
                await _record(conn, BLOCKLIST_JOB, len(blocklist.entries), None)
            self.bl_cache.invalidate()
        blocklist = await self.bl_cache.get()
        async with self.pool.acquire() as conn:
            due = await due_sources(conn, self.sources)
        started = []
        for source in due:
            if source.name in self.running:
                continue
            task = asyncio.create_task(self._run(source, blocklist))
            self.running[source.name] = task
            started.append(task)
        return started

    async def _run(self, source, blocklist) -> None:
        try:
            await run_source(self.pool, source, self.ctx, blocklist)
        finally:
            self.running.pop(source.name, None)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=10)
    ctx = SeedContext(fetcher=build_fetcher(settings), settings=settings)
    seeder = Seeder(pool, ctx, default_sources(settings), blocklist_cache(pool, ttl=60))
    stop = asyncio.Event()
    install_stop_handlers(stop)
    log.info("seeder starting with %d sources", len(seeder.sources))
    while not stop.is_set():
        try:
            await seeder.cycle()
        except Exception:
            log.exception("seeder cycle failed")
        await sleep_or_stop(stop, CYCLE_SECONDS)
    for task in list(seeder.running.values()):
        task.cancel()
    await pool.close()
