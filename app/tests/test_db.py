import asyncpg

from torsearch.db import migrate


async def test_migrate_creates_schema_and_is_idempotent(db):
    async with db.acquire() as c:
        assert await migrate(c) == []  # fixture already applied everything
        tables = {
            r["tablename"]
            for r in await c.fetch("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        }
    assert {
        "onions", "onion_sources", "pages", "snapshots", "links", "probes", "uptime_daily",
        "entities", "entity_sightings", "watchlists", "alerts", "blocklist_sources",
        "blocklist_entries", "blocklist_rules", "seed_runs", "schema_migrations",
    } <= tables


async def test_jsonb_round_trips_as_dict(db):
    async with db.acquire() as c:
        oid = await c.fetchval("INSERT INTO onions(address) VALUES ('x') RETURNING id")
        pid = await c.fetchval(
            "INSERT INTO pages(onion_id, url) VALUES ($1, 'http://x.onion/') RETURNING id", oid
        )
        sid = await c.fetchval(
            "INSERT INTO snapshots(page_id, headers, content_hash, simhash) "
            "VALUES ($1, $2, 'h', 0) RETURNING id",
            pid, {"server": "nginx"},
        )
        assert await c.fetchval("SELECT headers FROM snapshots WHERE id = $1", sid) == {"server": "nginx"}


class _DeadlocksOnce:
    """A connection whose first statement matching `sql` loses a deadlock."""

    def __init__(self, conn, sql):
        self._conn, self._sql, self.deadlocked = conn, sql, False

    def __getattr__(self, name):
        return getattr(self._conn, name)

    async def execute(self, query, *args):
        if query == self._sql and not self.deadlocked:
            self.deadlocked = True
            await self._conn.execute(query, *args)  # applied, then rolled back with the transaction
            raise asyncpg.DeadlockDetectedError("deadlock detected")
        return await self._conn.execute(query, *args)


async def test_migration_that_loses_a_deadlock_is_retried(db, monkeypatch):
    from torsearch import db as db_module

    monkeypatch.setattr(db_module.asyncio, "sleep", _no_sleep)
    sql = "CREATE TABLE retried (id int)"
    async with db.acquire() as c:
        conn = _DeadlocksOnce(c, sql)
        await db_module._apply(conn, "999_retried.sql", sql)
        assert conn.deadlocked
        assert await c.fetchval("SELECT count(*) FROM schema_migrations WHERE name = '999_retried.sql'") == 1


async def _no_sleep(_seconds):
    pass


async def test_compact_links_migration_keeps_every_links_url(db):
    """009_compact_links.sql cuts the target's http origin off stored URLs and nothing else."""
    from helpers import label, seed_page

    a, b = label(1), label(2)
    _, pid, _ = await seed_page(db, a)
    urls = [f"http://{b}.onion/x?y=1", f"http://{b}.onion/", f"https://{b}.onion/s", f"http://{b}.onion:81/p"]
    async with db.acquire() as c:
        bid = await c.fetchval("INSERT INTO onions(address) VALUES ($1) RETURNING id", b)
        await c.execute(  # links as it was before the migration
            "DROP INDEX links_from_page_idx; ALTER TABLE links RENAME COLUMN to_path TO to_url;"
            "ALTER TABLE links ADD PRIMARY KEY (from_page_id, to_url);"
            "DELETE FROM schema_migrations WHERE name = '009_compact_links.sql'"
        )
        await c.executemany("INSERT INTO links(from_page_id, to_onion_id, to_url) VALUES ($1, $2, $3)",
                            [(pid, bid, u) for u in urls])
        assert await migrate(c) == ["009_compact_links.sql"]
        paths = sorted(r["to_path"] for r in await c.fetch("SELECT to_path FROM links"))
        assert paths == sorted(["/x?y=1", "/", f"https://{b}.onion/s", f"http://{b}.onion:81/p"])
        assert await c.fetchval("SELECT count(*) FROM pg_constraint WHERE conrelid = 'links'::regclass "
                                "AND contype = 'p'") == 0
