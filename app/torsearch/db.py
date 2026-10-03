import asyncio
import json
import logging
from importlib import resources

import asyncpg

from torsearch.config import get_settings

log = logging.getLogger(__name__)
MIGRATION_LOCK_ID = 727301
MIGRATION_ATTEMPTS = 5


async def init_connection(conn: asyncpg.Connection) -> None:
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def create_pool(dsn: str, *, min_size: int = 1, max_size: int = 20) -> asyncpg.Pool:
    return await asyncpg.create_pool(dsn, min_size=min_size, max_size=max_size, init=init_connection)


async def migrate(conn: asyncpg.Connection) -> list[str]:
    """Apply unapplied migrations/*.sql in name order; return the names applied."""
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
    )
    applied = {r["name"] for r in await conn.fetch("SELECT name FROM schema_migrations")}
    files = sorted(
        (f for f in resources.files("torsearch.migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    done = []
    for f in files:
        if f.name in applied:
            continue
        await _apply(conn, f.name, f.read_text())
        done.append(f.name)
    return done


async def _apply(conn: asyncpg.Connection, name: str, sql: str) -> None:
    """Apply one migration in a transaction. Services left running through an upgrade write
    to the same tables in their own order, so a migration can lose a deadlock to one of
    them; it was rolled back whole, and is tried again."""
    for attempt in range(1, MIGRATION_ATTEMPTS + 1):
        try:
            async with conn.transaction():
                await conn.execute(sql)
                await conn.execute("INSERT INTO schema_migrations(name) VALUES ($1)", name)
            return
        except asyncpg.DeadlockDetectedError:
            if attempt == MIGRATION_ATTEMPTS:
                raise
            log.warning("migration %s deadlocked with a running service, retrying", name)
            await asyncio.sleep(1)


async def connect_with_retry(dsn: str, attempts: int = 30) -> asyncpg.Connection:
    for i in range(attempts):
        try:
            return await asyncpg.connect(dsn)
        except (OSError, asyncpg.CannotConnectNowError) as exc:
            if i == attempts - 1:
                raise
            log.info("database not ready (%s), retrying", exc)
            await asyncio.sleep(2)
    raise RuntimeError("unreachable")


async def run_migrate() -> None:
    conn = await connect_with_retry(get_settings().database_url)
    try:
        await conn.execute("SELECT pg_advisory_lock($1)", MIGRATION_LOCK_ID)
        applied = await migrate(conn)
        log.info("applied migrations: %s", applied or "none")
    finally:
        await conn.close()
