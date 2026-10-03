from dataclasses import dataclass
from datetime import datetime, timedelta

from torsearch.fetch import Fetcher, FetchResult
from torsearch.monitor.schedule import next_probe_delay, next_status
from torsearch.onion import root_url

PROBE_LEASE = timedelta(minutes=15)


@dataclass
class ProbeOutcome:
    ok: bool
    status_code: int | None
    latency_ms: int
    error: str | None
    socks_error: int | None
    tor_instance: str


async def probe_onion(fetcher: Fetcher, label: str, *, max_bytes: int = 65536) -> ProbeOutcome:
    tried: set[str] = set()
    res: FetchResult | None = None
    for _ in range(2):
        async with fetcher.session(label, exclude=frozenset(tried)) as session:
            tried.add(session.ep.name)
            res = await session.get(root_url(label), allow_types=None, max_bytes=max_bytes, max_redirects=0)
        if res.reachable:
            break
    assert res is not None
    return ProbeOutcome(
        ok=res.reachable,
        status_code=res.status,
        latency_ms=res.latency_ms,
        error=None if res.reachable else res.error,
        socks_error=res.socks_error,
        tor_instance=res.tor_instance,
    )


async def claim_due(conn, limit: int) -> list[tuple[int, str]]:
    rows = await conn.fetch(
        """
        UPDATE onions SET next_probe_at = now() + $2::interval
        WHERE id IN (
          SELECT id FROM onions WHERE NOT blocked AND next_probe_at <= now()
          ORDER BY next_probe_at LIMIT $1 FOR UPDATE SKIP LOCKED
        )
        RETURNING id, address
        """,
        limit, PROBE_LEASE,
    )
    return [(r["id"], r["address"]) for r in rows]


async def record_probe(conn, onion_id: int, outcome: ProbeOutcome, now: datetime | None = None) -> str | None:
    async with conn.transaction():
        row = await conn.fetchrow("SELECT status, down_since FROM onions WHERE id = $1 FOR UPDATE", onion_id)
        if row is None:
            return None
        now = now or await conn.fetchval("SELECT now()")
        status, since = next_status(row["status"], row["down_since"], outcome.ok, now)
        await conn.execute(
            "INSERT INTO probes(onion_id, ts, ok, status_code, latency_ms, error, socks_error, tor_instance) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            onion_id, now, outcome.ok, outcome.status_code, outcome.latency_ms, outcome.error,
            outcome.socks_error, outcome.tor_instance,
        )
        await conn.execute(
            "UPDATE onions SET status = $2, down_since = $3, "
            "last_seen_up = CASE WHEN $4::bool THEN $5 ELSE last_seen_up END, "
            "next_probe_at = $5 + $6::interval WHERE id = $1",
            onion_id, status, since, outcome.ok, now, next_probe_delay(status, since, now),
        )
    return status
