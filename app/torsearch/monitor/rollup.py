from torsearch.scoring import reliability


async def rollup_uptime(conn, days: int = 2) -> None:
    await conn.execute(
        """
        INSERT INTO uptime_daily(onion_id, day, checks, ok)
        SELECT onion_id, (ts AT TIME ZONE 'UTC')::date, count(*), count(*) FILTER (WHERE ok)
        FROM probes
        WHERE ts >= (((now() AT TIME ZONE 'UTC')::date - $1::int)::timestamp AT TIME ZONE 'UTC')
        GROUP BY 1, 2
        ON CONFLICT (onion_id, day) DO UPDATE SET checks = EXCLUDED.checks, ok = EXCLUDED.ok
        """,
        days,
    )


async def refresh_source_counts(conn) -> None:
    await conn.execute(
        """
        UPDATE onions o SET source_count = s.c
        FROM (SELECT onion_id, count(*) AS c FROM onion_sources GROUP BY onion_id) s
        WHERE s.onion_id = o.id AND o.source_count <> s.c
        """
    )


async def recompute_reliability(conn) -> int:
    await refresh_source_counts(conn)
    rows = await conn.fetch(
        """
        SELECT o.id, o.source_count,
               extract(epoch FROM now() - o.first_seen) / 86400 AS age_days,
               extract(epoch FROM now() - o.last_seen_up) / 86400 AS days_since_up,
               (SELECT sum(u.ok)::float / nullif(sum(u.checks), 0) FROM uptime_daily u
                 WHERE u.onion_id = o.id AND u.day >= current_date - 30) AS ratio
        FROM onions o WHERE NOT o.blocked
        """
    )
    ids = [r["id"] for r in rows]
    scores = [
        reliability(
            r["ratio"], r["source_count"], float(r["age_days"]),
            None if r["days_since_up"] is None else float(r["days_since_up"]),
        )
        for r in rows
    ]
    if ids:
        await conn.execute(
            "UPDATE onions o SET reliability = u.r FROM unnest($1::bigint[], $2::real[]) AS u(id, r) WHERE o.id = u.id",
            ids, scores,
        )
    return len(ids)


async def prune_probes(conn, retention_days: int) -> int:
    result = await conn.execute(
        "DELETE FROM probes WHERE ts < now() - make_interval(days => $1)", retention_days
    )
    return int(result.split()[-1])


async def refresh_entity_stats(conn) -> None:
    """Recount the Entities list (entity_stats); readers keep the old counts meanwhile."""
    await conn.execute("REFRESH MATERIALIZED VIEW CONCURRENTLY entity_stats")
