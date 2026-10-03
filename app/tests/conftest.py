import os

import asyncpg
import httpx
import pytest

from torsearch.db import init_connection, migrate

TEST_DSN = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture
async def db():
    """A migrated asyncpg pool on a freshly reset public schema."""
    if not TEST_DSN:
        pytest.skip("TEST_DATABASE_URL not set")
    conn = await asyncpg.connect(TEST_DSN)
    await conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    await conn.close()
    pool = await asyncpg.create_pool(TEST_DSN, min_size=1, max_size=5, init=init_connection)
    async with pool.acquire() as c:
        await migrate(c)
    yield pool
    await pool.close()


@pytest.fixture
async def client(db):
    from torsearch.web.app import create_app

    app = create_app(pool=db)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c
