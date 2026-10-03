import asyncio
import hashlib
from datetime import timedelta

from helpers import label, make_fetcher, onion_id
from torsearch.blocklist import Blocklist
from torsearch.config import Settings
from torsearch.seeder.base import Candidate, SeedContext, SourceError
from torsearch.seeder.blocklists import load_blocklist_source, read_location, refresh_blocklists
from torsearch.seeder.runner import BLOCKLIST_JOB, Seeder, due_sources, run_source
from torsearch.service import blocklist_cache

A, B, C = label(1), label(2), label(3)


class FakeSource:
    def __init__(self, name, cands=(), interval=timedelta(hours=1), exc=None):
        self.name, self.cands, self.interval, self.exc = name, list(cands), interval, exc
        self.calls = 0

    async def harvest(self, ctx):
        self.calls += 1
        if self.exc:
            raise self.exc
        return self.cands


class BlockingSource:
    def __init__(self, name, event, cands=(), interval=timedelta(hours=1)):
        self.name, self.event, self.cands, self.interval = name, event, list(cands), interval
        self.calls = 0

    async def harvest(self, ctx):
        self.calls += 1
        await self.event.wait()
        return self.cands


def ctx() -> SeedContext:
    return SeedContext(fetcher=make_fetcher(lambda req: None), settings=Settings(blocklist_sources=""))


async def test_run_source_registers_and_records_run(db):
    src = FakeSource("fake", [Candidate(A, "fake", "r"), Candidate(B, "fake", None), Candidate("bad", "fake")])
    assert await run_source(db, src, ctx(), Blocklist()) == 2
    async with db.acquire() as c:
        run = await c.fetchrow("SELECT found, error FROM seed_runs WHERE source = 'fake'")
        assert (run["found"], run["error"]) == (3, None)
        assert await c.fetchval("SELECT source_count FROM onions WHERE address = $1", A) == 1


async def test_run_source_records_errors(db):
    src = FakeSource("broken", exc=SourceError("boom"))
    assert await run_source(db, src, ctx(), Blocklist()) == 0
    async with db.acquire() as c:
        assert "boom" in await c.fetchval("SELECT error FROM seed_runs WHERE source = 'broken'")


async def test_due_sources_respects_intervals(db):
    hourly, always = FakeSource("hourly"), FakeSource("always", interval=timedelta(0))
    async with db.acquire() as c:
        assert [s.name for s in await due_sources(c, [hourly, always])] == ["hourly", "always"]
    await run_source(db, hourly, ctx(), Blocklist())
    await run_source(db, always, ctx(), Blocklist())
    async with db.acquire() as c:
        assert [s.name for s in await due_sources(c, [hourly, always])] == ["always"]


async def test_load_blocklist_source_replaces_entries(db, tmp_path):
    md5 = hashlib.md5(f"{B}.onion".encode()).hexdigest()
    f = tmp_path / "bl.txt"
    f.write_text(f"# list\n{A}\n{md5}\njunk\n")
    async with db.acquire() as c:
        assert await load_blocklist_source(c, str(f), await read_location(None, str(f))) == 2
        assert await load_blocklist_source(c, str(f), f"{C}\n") == 1
        rows = {r["value"] for r in await c.fetch("SELECT value FROM blocklist_entries")}
        src = await c.fetchrow("SELECT entry_count, last_loaded FROM blocklist_sources WHERE location = $1", str(f))
    assert rows == {C}
    assert src["entry_count"] == 1 and src["last_loaded"] is not None


async def test_refresh_blocklists_blocks_existing_onions(db, tmp_path):
    await onion_id(db, B)
    f = tmp_path / "bl.txt"
    f.write_text(hashlib.md5(f"{B}.onion".encode()).hexdigest() + "\n")
    bl = await refresh_blocklists(db, None, [str(f), str(tmp_path / "missing.txt")])
    assert bl.address_blocked(B)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT blocked FROM onions WHERE address = $1", B)


async def test_seeder_cycle_runs_due_sources_once(db):
    slow = FakeSource("slow", [Candidate(A, "slow")])
    seeder = Seeder(db, ctx(), [slow], blocklist_cache(db))
    tasks = await seeder.cycle()
    assert len(tasks) == 1
    await asyncio.gather(*tasks)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM seed_runs WHERE source = $1", BLOCKLIST_JOB) == 1
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", A) == 1
    assert await seeder.cycle() == []
    assert slow.calls == 1


async def test_seeder_cycle_skips_source_already_running(db):
    event = asyncio.Event()
    blocking = BlockingSource("blocking", event)
    seeder = Seeder(db, ctx(), [blocking], blocklist_cache(db))
    first = await seeder.cycle()
    assert len(first) == 1
    second = await seeder.cycle()
    assert second == []
    assert blocking.calls == 1
    event.set()
    await asyncio.gather(*first)
