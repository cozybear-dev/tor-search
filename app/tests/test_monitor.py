from datetime import datetime, timedelta, timezone

import httpx

from helpers import label, make_fetcher, onion_id
from torsearch.monitor.prober import ProbeOutcome, claim_due, probe_onion, record_probe
from torsearch.monitor.rollup import prune_probes, recompute_reliability, rollup_uptime

A, B = label(1), label(2)
OK = ProbeOutcome(True, 200, 100, None, None, "t1")
FAIL = ProbeOutcome(False, None, 30000, "socks", 0xF0, "t1")


async def test_probe_retries_on_a_different_instance():
    used: list[str] = []

    def handler(req):
        if len(used) == 1:
            raise httpx.ConnectTimeout("first circuit failed")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"hi")

    out = await probe_onion(make_fetcher(handler, names=("t1", "t2"), used=used), A)
    assert out.ok and out.status_code == 200 and out.error is None
    assert len(used) == 2 and used[0] != used[1] and out.tor_instance == used[1]


async def test_probe_down_after_both_attempts_fail():
    def handler(req):
        raise httpx.ConnectTimeout("down")
    out = await probe_onion(make_fetcher(handler, names=("t1", "t2")), A)
    assert not out.ok and out.error == "timeout" and out.status_code is None


async def test_any_http_status_counts_as_up_and_redirects_are_not_followed():
    requested = []

    def handler(req):
        requested.append(req.url.path)
        return httpx.Response(302, headers={"location": "/elsewhere"})
    out = await probe_onion(make_fetcher(handler), A)
    assert out.ok and out.status_code == 302 and requested == ["/"]


async def test_record_probe_transitions_and_schedules(db):
    oid = await onion_id(db, A)
    t0 = datetime(2026, 9, 1, tzinfo=timezone.utc)
    async with db.acquire() as c:
        assert await record_probe(c, oid, OK, now=t0) == "up"
        row = await c.fetchrow("SELECT * FROM onions WHERE id = $1", oid)
        assert row["last_seen_up"] == t0 and row["next_probe_at"] == t0 + timedelta(hours=2)
        assert await record_probe(c, oid, FAIL, now=t0 + timedelta(hours=1)) == "down"
        assert await record_probe(c, oid, FAIL, now=t0 + timedelta(days=3)) == "down"
        row = await c.fetchrow("SELECT * FROM onions WHERE id = $1", oid)
        assert row["down_since"] == t0 + timedelta(hours=1)
        assert row["next_probe_at"] == t0 + timedelta(days=3, hours=12)
        assert await record_probe(c, oid, FAIL, now=t0 + timedelta(days=32)) == "dead"
        assert await record_probe(c, oid, OK, now=t0 + timedelta(days=40)) == "up"
        probes = await c.fetch("SELECT ok, socks_error FROM probes WHERE onion_id = $1 ORDER BY ts", oid)
    assert [p["ok"] for p in probes] == [True, False, False, False, True]
    assert probes[1]["socks_error"] == 0xF0


async def test_claim_due_leases_and_skips_blocked(db):
    a, b = await onion_id(db, A), await onion_id(db, B)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", b)
        assert await claim_due(c, 10) == [(a, A)]
        assert await claim_due(c, 10) == []


async def test_rollup_reliability_and_prune(db):
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        await c.executemany(
            "INSERT INTO probes(onion_id, ts, ok) VALUES ($1, now() - $2::interval, $3)",
            [(oid, timedelta(minutes=m), ok) for m, ok in ((1, True), (2, True), (3, True), (4, False))],
        )
        await c.execute("INSERT INTO probes(onion_id, ts, ok) VALUES ($1, now() - interval '200 days', true)", oid)
        await c.execute("INSERT INTO onion_sources(onion_id, source) VALUES ($1, 'extra')", oid)
        await c.execute("UPDATE onions SET last_seen_up = now() WHERE id = $1", oid)
        await rollup_uptime(c)
        await rollup_uptime(c)  # idempotent
        day = await c.fetchrow(
            "SELECT sum(checks) AS checks, sum(ok) AS ok FROM uptime_daily "
            "WHERE onion_id = $1 AND day >= current_date - 1", oid,
        )
        assert (day["checks"], day["ok"]) == (4, 3)
        assert await recompute_reliability(c) == 1
        row = await c.fetchrow("SELECT source_count, reliability FROM onions WHERE id = $1", oid)
        assert row["source_count"] == 2 and row["reliability"] > 0.5
        assert await prune_probes(c, 90) == 1
