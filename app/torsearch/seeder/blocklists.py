import logging
from pathlib import Path

from torsearch.blocklist import Blocklist, load_blocklist, parse_entry
from torsearch.seeder.base import require_ok
from torsearch.store import apply_address_blocklist

log = logging.getLogger(__name__)


async def read_location(fetcher, location: str) -> str:
    if location.startswith(("http://", "https://")):
        async with fetcher.session("seed:blocklists") as session:
            res = await session.get(location, allow_types=None, max_bytes=50_000_000, same_host_only=False)
        return require_ok(res).text()
    return Path(location).read_text("utf-8", errors="replace")


async def load_blocklist_source(conn, location: str, text: str) -> int:
    entries = sorted({e for line in text.splitlines() if (e := parse_entry(line))})
    async with conn.transaction():
        sid = await conn.fetchval(
            "INSERT INTO blocklist_sources(location) VALUES ($1) "
            "ON CONFLICT (location) DO UPDATE SET location = EXCLUDED.location RETURNING id",
            location,
        )
        await conn.execute("DELETE FROM blocklist_entries WHERE source_id = $1", sid)
        if entries:
            values, algos = map(list, zip(*entries))
            await conn.execute(
                "INSERT INTO blocklist_entries(value, algo, source_id) "
                "SELECT v, a, $3 FROM unnest($1::text[], $2::text[]) AS t(v, a) ON CONFLICT DO NOTHING",
                values, algos, sid,
            )
        await conn.execute(
            "UPDATE blocklist_sources SET last_loaded = now(), entry_count = $2 WHERE id = $1", sid, len(entries)
        )
    return len(entries)


async def refresh_blocklists(pool, fetcher, configured: list[str]) -> Blocklist:
    async with pool.acquire() as conn:
        stored = [r["location"] for r in await conn.fetch("SELECT location FROM blocklist_sources ORDER BY id")]
    for location in dict.fromkeys([*configured, *stored]):
        try:
            text = await read_location(fetcher, location)
            async with pool.acquire() as conn:
                count = await load_blocklist_source(conn, location, text)
            log.info("blocklist %s: %d entries", location, count)
        except Exception:
            log.exception("blocklist source %s failed", location)
    async with pool.acquire() as conn:
        blocklist = await load_blocklist(conn)
        blocked = await apply_address_blocklist(conn, blocklist)
    if blocked:
        log.info("blocked %d stored onions from blocklists", blocked)
    return blocklist
