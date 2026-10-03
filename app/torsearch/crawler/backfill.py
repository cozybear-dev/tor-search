"""One-off re-scans of already-stored snapshots after the extraction logic grew.

Pages are only re-extracted when their content changes, so pages crawled before an
extractor existed never get its results. Their raw HTML is still stored, so the latest
snapshot of every page is re-scanned the same way process_page scans a fresh fetch:
- backfill-markup registers onions hidden in markup and headers;
- backfill-entities records entities (magnets, IPs, social profiles, ...) from links,
  headers and text, dated by the snapshot they came from.
"""
import logging
from contextlib import aclosing

import zstandard

from torsearch.blocklist import Blocklist
from torsearch.config import get_settings
from torsearch.crawler.pipeline import markup_onions, parse_result, text_onions
from torsearch.db import create_pool
from torsearch.entities import extract_page_entities
from torsearch.fetch import FetchResult
from torsearch.monitor.rollup import refresh_source_counts
from torsearch.service import blocklist_cache
from torsearch.store import register_onions, save_entities

log = logging.getLogger(__name__)
BATCH = 2000
PROGRESS_EVERY = 50_000

_LATEST = """
SELECT o.address, p.id AS page_id, p.onion_id, p.url, s.headers, s.raw_html, s.fetched_at
FROM pages p JOIN snapshots s ON s.id = p.latest_snapshot_id JOIN onions o ON o.id = p.onion_id
WHERE s.raw_html IS NOT NULL AND NOT o.blocked
"""


async def _latest_pages(conn):
    """(row, body, parsed) for the latest stored snapshot of every page not on a blocked onion."""
    dz = zstandard.ZstdDecompressor()
    async with conn.transaction():
        async for row in conn.cursor(_LATEST, prefetch=200):
            try:
                raw = dz.decompress(row["raw_html"])
            except zstandard.ZstdError:
                continue
            url, headers = row["url"], row["headers"]
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            body, parsed = parse_result(
                FetchResult(url=url, final_url=url, headers=headers, content_type=ctype, body=raw)
            )
            yield row, body, parsed


async def backfill_markup(pool, blocklist: Blocklist) -> tuple[int, int]:
    """(pages scanned, onions new to the index)."""
    scanned = new = 0
    pending: list[tuple[str, str, str]] = []
    async with pool.acquire() as read, pool.acquire() as write, aclosing(_latest_pages(read)) as pages:
        async for row, body, parsed in pages:
            scanned += 1
            own, url, headers = row["address"], row["url"], row["headers"]
            hidden = markup_onions(body, headers, text_onions(parsed, own), own)
            pending += [(lbl, f"markup:{own}", url) for lbl in hidden]
            if len(pending) >= BATCH:
                new += await register_onions(write, pending, blocklist)
                pending = []
            if scanned % PROGRESS_EVERY == 0:
                log.info("backfill-markup: %d pages scanned, %d new onions so far", scanned, new)
        if pending:
            new += await register_onions(write, pending, blocklist)
    return scanned, new


async def backfill_entities(pool) -> tuple[int, int]:
    """(pages scanned, entity sightings new to the index)."""
    scanned = 0
    async with pool.acquire() as read, pool.acquire() as write, aclosing(_latest_pages(read)) as pages:
        before = await write.fetchval("SELECT count(*) FROM entity_sightings")
        async for row, _, parsed in pages:
            scanned += 1
            own = ("onion", row["address"])
            entities = {k: m for k, m in extract_page_entities(parsed, row["headers"]).items() if k != own}
            await save_entities(write, row["onion_id"], row["page_id"], entities, seen_at=row["fetched_at"])
            if scanned % PROGRESS_EVERY == 0:
                log.info("backfill-entities: %d pages scanned", scanned)
        new = await write.fetchval("SELECT count(*) FROM entity_sightings") - before
    return scanned, new


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=3)
    try:
        scanned, new = await backfill_markup(pool, await blocklist_cache(pool).get())
        async with pool.acquire() as conn:
            await refresh_source_counts(conn)
        log.info("backfill-markup: done, %d pages scanned, %d new onions", scanned, new)
    finally:
        await pool.close()


async def entities_main() -> None:
    pool = await create_pool(get_settings().database_url, max_size=3)
    try:
        scanned, new = await backfill_entities(pool)
        log.info("backfill-entities: done, %d pages scanned, %d new entity sightings", scanned, new)
    finally:
        await pool.close()
