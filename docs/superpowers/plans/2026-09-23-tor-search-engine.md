# localscanner — Tor OSINT Search Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A fully local, Docker-Compose-based Tor search engine for threat intel: it discovers v3 onions from many sources, crawls them (metadata + body text), tracks uptime over time, extracts OSINT entities, detects page changes and mirrors, raises watchlist alerts, and serves a simple search UI.

**Architecture:** One Python package (`torsearch`) built into one image and run as four long-lived services (`seeder`, `crawler`, `monitor`, `web`) plus a one-shot `migrate`. All state, including the crawl frontier, lives in PostgreSQL 16; full-text search uses `tsvector`/GIN. All outbound traffic goes through three Tor SOCKS containers; app containers sit on an `internal: true` network, so they have no direct route to the internet.

**Tech Stack:** Python 3.12, asyncpg, httpx 0.27 + httpx-socks 0.9, selectolax, zstandard, mmh3, FastAPI + Jinja2 (server-rendered, no JS), PostgreSQL 16 (+pg_trgm), Debian `tor`, Docker Compose v2 (≥2.24), pytest + pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-09-23-tor-search-engine-design.md`

## Global Constraints

- Python 3.12 (`python:3.12-slim`), PostgreSQL 16 (`postgres:16`), Docker Compose v2 ≥ 2.24 (uses `env_file` with `required: false`).
- App containers (`migrate`, `seeder`, `crawler`, `monitor`, `web`, `test`) attach only to the `internal` network (`internal: true`); only `tor1..3` also attach to `egress`. `web` additionally joins `frontend` to publish its port.
- Web UI is published on `127.0.0.1:8080` only.
- Text-only crawling: accepted content types are `text/html`, `application/xhtml+xml`, `text/plain`. Favicon bytes are hashed, never stored. Raw HTML is stored zstd-compressed (when `STORE_RAW_HTML=true`) but is **never rendered** in the UI. Page text is always HTML-escaped when displayed.
- Only valid v3 onions (56-char base32 label with a valid SHA3 checksum and version byte 0x03) are ever stored. v2 is dropped.
- Limits (defaults, env-configurable): `MAX_PAGE_BYTES=2000000`, `MAX_PAGES_PER_ONION=50`, `MAX_DEPTH=3`, `FETCH_TIMEOUT=45`, `PROBE_TIMEOUT=30`.
- Re-crawl: 7 days normally, 1 day for hubs, 6 hours after an unreachable root.
- Probe schedule: up / unknown / down < 24h → 2h; down 1–7d → 12h; down 7–30d → 1 day; down ≥ 30d → 7 days and status `dead`.
- Blocklist (addresses/hashes + keyword/regex rules) ships **empty**. Nothing is filtered unless the user configures it.
- darknet.report is out of scope for v1.
- Tests run in Docker: `docker compose --profile test run --rm test <pytest args>` (the `test` service mounts `./app`, so no rebuild is needed for code changes; rebuild with `--build` after dependency changes).
- Commit after every task; commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Tor is flaky; a root fetch fails mid-crawl.** The onion must be rescheduled (~6h), its lease cleared, and the crawler must not mark it down or dead (only the monitor owns status transitions to down/dead). Pinned by `test_unreachable_root_reschedules_and_releases_lock` in Task 12.
2. **Hostile page content reaches the UI.** Titles, snippets and bodies containing `<script>` must render escaped, including `ts_headline` snippets. Pinned by `test_search_escapes_html_in_snippets_and_titles` in Task 17.
3. **Odd encodings and oversized responses.** A declared `iso-8859-1` charset must decode correctly, unknown charsets must fall back to UTF-8 instead of crashing, and pages over the byte cap must be skipped rather than stored truncated. Pinned by the `test_text_*` / `test_too_large_*` tests in Task 8 and `test_oversized_page_is_not_stored` in Task 12.
4. **Arbitrary search input.** Empty queries, operator soup (`"a" OR -b &&`), stopword-only queries and unknown filter values must never return 500. Pinned by `test_search_tolerates_weird_queries` in Task 17.
5. **One page reached through URL variants** (fragment, uppercase host, default port, `www.` subdomain) must be stored as a single page row. Pinned by `test_normalize_url` in Task 2 and `test_url_variants_collapse_to_one_page` in Task 12.

## File Structure

```
.gitignore  .env.example  docker-compose.yml  README.md
seeds/example.txt                    # manual seeds (mounted read-only into seeder at /seeds)
scripts/smoke.sh                     # end-to-end smoke check
db/init/01-test-db.sql               # creates torsearch_test database on first postgres start
tor/Dockerfile  tor/torrc
app/Dockerfile  app/pyproject.toml
app/torsearch/
  __init__.py  __main__.py           # CLI dispatch: migrate|seeder|crawler|monitor|web
  config.py                          # Settings (env) + split_csv
  db.py                              # pool, jsonb codec, migrations runner
  migrations/__init__.py  migrations/001_init.sql
  onion.py                           # v3 encode/validate, extraction, URL normalization
  parse.py                           # HTML/text -> ParsedPage
  hashing.py                         # sha256 content hash, simhash64, hamming, favicon hash
  entities.py                        # OSINT entity extraction + validators
  blocklist.py                       # entry parsing, Blocklist matcher, DB loader
  cache.py                           # TTLCache for blocklist/watchlists in long-running services
  scoring.py                         # reliability score
  store.py                           # DB write helpers shared by crawler/seeder/web
  watchlists.py                      # watchlist matching -> alerts
  tor_pool.py                        # SOCKS endpoints, consistent pick, health cooldown
  fetch.py                           # Fetcher/FetchSession/FetchResult, error classification
  crawler/__init__.py  crawler/pipeline.py  crawler/frontier.py  crawler/worker.py
  monitor/__init__.py  monitor/schedule.py  monitor/prober.py  monitor/rollup.py  monitor/main.py
  seeder/__init__.py  seeder/base.py  seeder/sources.py  seeder/onion_location.py
  seeder/catalog.py  seeder/blocklists.py  seeder/runner.py
  web/__init__.py  web/app.py  web/deps.py  web/queries.py
  web/routes/__init__.py  web/routes/search.py  web/routes/onions.py  web/routes/osint.py  web/routes/admin.py
  web/templates/*.html  web/static/style.css
app/tests/
  conftest.py  helpers.py  test_<module>.py ...
```

Test files import shared fixtures from `conftest.py` (the `db` fixture yields a migrated asyncpg pool on a fresh schema) and constants/helpers from `helpers.py` (`A`, `B`, `C` valid onion labels; `make_fetcher`; `seed_page`). There is no `tests/__init__.py`, so pytest's default `prepend` import mode puts `tests/` on `sys.path` and `from helpers import ...` works.

---

### Task 1: Project skeleton, Docker infrastructure, config, DB + migrations

**Files:**
- Create: `.gitignore`, `.env.example`, `docker-compose.yml`, `seeds/example.txt`, `db/init/01-test-db.sql`
- Create: `tor/Dockerfile`, `tor/torrc`
- Create: `app/Dockerfile`, `app/pyproject.toml`
- Create: `app/torsearch/__init__.py`, `app/torsearch/__main__.py`, `app/torsearch/config.py`, `app/torsearch/db.py`
- Create: `app/torsearch/migrations/__init__.py`, `app/torsearch/migrations/001_init.sql`
- Create: `app/torsearch/crawler/__init__.py`, `app/torsearch/monitor/__init__.py`, `app/torsearch/seeder/__init__.py`, `app/torsearch/web/__init__.py`, `app/torsearch/web/routes/__init__.py` (all empty)
- Test: `app/tests/conftest.py`, `app/tests/helpers.py`, `app/tests/test_db.py`, `app/tests/test_config.py`

**Interfaces:**
- Produces: `torsearch.config.Settings` (fields listed below), `get_settings() -> Settings`, `split_csv(value: str) -> list[str]`
- Produces: `torsearch.db.create_pool(dsn: str, *, min_size: int = 1, max_size: int = 20) -> asyncpg.Pool`, `init_connection(conn)`, `migrate(conn) -> list[str]` (names of newly applied files), `connect_with_retry(dsn, attempts=30) -> asyncpg.Connection`, `run_migrate() -> None`
- Produces: DB schema (all tables used by later tasks); test fixture `db` (asyncpg pool)

- [ ] **Step 1: Create repository plumbing files**

`.gitignore`:
```
.env
__pycache__/
*.egg-info/
.pytest_cache/
```

`.env.example`:
```
# Copy to .env and adjust. Every value has a sensible default in torsearch/config.py.
DATABASE_URL=postgresql://torsearch:torsearch@postgres:5432/torsearch
TOR_INSTANCES=tor1:9050,tor2:9050,tor3:9050
CRAWLER_CONCURRENCY=40
PROBE_CONCURRENCY=60
MAX_PAGES_PER_ONION=50
MAX_DEPTH=3
MAX_PAGE_BYTES=2000000
STORE_RAW_HTML=true
FETCH_TIMEOUT=45
PROBE_TIMEOUT=30
POLITENESS_DELAY=1.5
HUB_THRESHOLD=20
TRANCO_TOP_N=20000
SEED_KEYWORDS=forum,market,leak,ransomware,wiki,directory,news,bitcoin,hacking,paste,carding,exploit
# Extra comma-separated URLs whose text is scanned for onion addresses (fetched via Tor)
SEED_URLS=
# Comma-separated blocklist sources (URL or file path). One entry per line: onion address,
# MD5 or SHA-256 hex of the address. EMPTY BY DEFAULT - nothing is filtered unless you add sources.
# Example (Ahmia publishes MD5 hashes of banned onion domains; verify the current URL on ahmia.fi):
# BLOCKLIST_SOURCES=https://ahmia.fi/blacklist/banned/
BLOCKLIST_SOURCES=
PROBE_RETENTION_DAYS=90
```

`seeds/example.txt`:
```
# Manual seeds. Any *.txt file in this directory is scanned by the seeder every 10 minutes.
# Put one onion per line (with or without .onion / http://), or paste any text containing onion URLs.
```

`db/init/01-test-db.sql`:
```sql
CREATE DATABASE torsearch_test;
```

- [ ] **Step 2: Create the Tor image**

`tor/torrc`:
```
SocksPort 0.0.0.0:9050 IsolateSOCKSAuth ExtendedErrors
SocksPolicy accept 10.0.0.0/8
SocksPolicy accept 172.16.0.0/12
SocksPolicy accept 192.168.0.0/16
SocksPolicy accept 127.0.0.0/8
SocksPolicy reject *
DataDirectory /var/lib/tor
Log notice stdout
MaxClientCircuitsPending 64
```

`tor/Dockerfile`:
```dockerfile
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY torrc /etc/tor/torrc
USER debian-tor
EXPOSE 9050
HEALTHCHECK --interval=60s --timeout=30s --start-period=120s --retries=3 \
  CMD curl -sf --max-time 25 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip | grep -q '"IsTor":true'
CMD ["tor", "-f", "/etc/tor/torrc"]
```

- [ ] **Step 3: Create the app image and package metadata**

`app/pyproject.toml`:
```toml
[project]
name = "torsearch"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = [
  "asyncpg>=0.29",
  "httpx>=0.27,<0.28",
  "httpx-socks[asyncio]>=0.9,<0.10",
  "selectolax>=0.3.21",
  "pydantic-settings>=2.4",
  "fastapi>=0.115",
  "uvicorn[standard]>=0.30",
  "jinja2>=3.1",
  "python-multipart>=0.0.9",
  "zstandard>=0.23",
  "mmh3>=4.1",
]

[project.optional-dependencies]
dev = ["pytest>=8", "pytest-asyncio>=0.24"]

[build-system]
requires = ["setuptools>=69"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["torsearch*"]

[tool.setuptools.package-data]
torsearch = ["migrations/*.sql", "web/templates/*.html", "web/static/*"]

[tool.pytest.ini_options]
asyncio_mode = "auto"
asyncio_default_fixture_loop_scope = "function"
testpaths = ["tests"]
```

`app/Dockerfile`:
```dockerfile
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY torsearch ./torsearch
RUN pip install --no-cache-dir -e ".[dev]"
COPY tests ./tests
ENTRYPOINT ["python", "-m", "torsearch"]
```

- [ ] **Step 4: Create docker-compose.yml**

```yaml
name: localscanner

x-app: &app
  build: ./app
  image: localscanner-app
  env_file:
    - path: .env
      required: false
  networks: [internal]
  restart: unless-stopped
  depends_on:
    migrate:
      condition: service_completed_successfully

x-tor: &tor
  build: ./tor
  image: localscanner-tor
  networks: [internal, egress]
  restart: unless-stopped

services:
  tor1:
    <<: *tor
    volumes: [tor1:/var/lib/tor]
  tor2:
    <<: *tor
    volumes: [tor2:/var/lib/tor]
  tor3:
    <<: *tor
    volumes: [tor3:/var/lib/tor]

  postgres:
    image: postgres:16
    environment:
      POSTGRES_USER: torsearch
      POSTGRES_PASSWORD: torsearch
      POSTGRES_DB: torsearch
    command: postgres -c shared_buffers=512MB -c work_mem=32MB -c max_connections=200
    volumes:
      - pgdata:/var/lib/postgresql/data
      - ./db/init:/docker-entrypoint-initdb.d:ro
    networks: [internal]
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U torsearch"]
      interval: 5s
      timeout: 5s
      retries: 20

  migrate:
    build: ./app
    image: localscanner-app
    env_file:
      - path: .env
        required: false
    command: ["migrate"]
    networks: [internal]
    depends_on:
      postgres: {condition: service_healthy}

  seeder:
    <<: *app
    command: ["seeder"]
    volumes: [./seeds:/seeds:ro]

  crawler:
    <<: *app
    command: ["crawler"]

  monitor:
    <<: *app
    command: ["monitor"]

  web:
    <<: *app
    command: ["web"]
    networks: [internal, frontend]
    ports: ["127.0.0.1:8080:8080"]

  test:
    build: ./app
    image: localscanner-app
    profiles: [test]
    entrypoint: ["pytest"]
    environment:
      TEST_DATABASE_URL: postgresql://torsearch:torsearch@postgres:5432/torsearch_test
      PYTHONPATH: /app
    volumes: [./app:/app]
    networks: [internal]
    depends_on:
      postgres: {condition: service_healthy}

networks:
  internal: {internal: true}
  egress: {}
  frontend: {}

volumes:
  pgdata: {}
  tor1: {}
  tor2: {}
  tor3: {}
```

- [ ] **Step 5: Create empty package files so the image builds**

Create empty files: `app/torsearch/__init__.py`, `app/torsearch/migrations/__init__.py`, `app/torsearch/crawler/__init__.py`, `app/torsearch/monitor/__init__.py`, `app/torsearch/seeder/__init__.py`, `app/torsearch/web/__init__.py`, `app/torsearch/web/routes/__init__.py`, and an empty `app/tests/.gitkeep` (the Dockerfile copies `tests`).

- [ ] **Step 6: Write the failing tests**

`app/tests/conftest.py`:
```python
import os

import asyncpg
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
```

`app/tests/helpers.py` (later tasks append to this file):
```python
from torsearch.onion import encode_v3


def label(n: int) -> str:
    """A deterministic, valid v3 onion label."""
    return encode_v3(bytes([n]) * 32)
```

Note: `helpers.py` imports `torsearch.onion`, which is created in Task 2. Until Task 2 lands, only import `helpers` from tests that exist after Task 2.

`app/tests/test_db.py`:
```python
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
```

`app/tests/test_config.py`:
```python
from torsearch.config import Settings, split_csv


def test_split_csv_trims_and_drops_empty():
    assert split_csv(" a, b ,,c ") == ["a", "b", "c"]
    assert split_csv("") == []


def test_settings_read_environment(monkeypatch):
    monkeypatch.setenv("MAX_PAGES_PER_ONION", "7")
    monkeypatch.setenv("STORE_RAW_HTML", "false")
    s = Settings()
    assert s.max_pages_per_onion == 7
    assert s.store_raw_html is False
    assert s.blocklist_sources == ""
```

- [ ] **Step 7: Run tests to verify they fail**

Run: `docker compose --profile test run --rm --build test tests/test_db.py tests/test_config.py -v`
Expected: collection errors: `ModuleNotFoundError: No module named 'torsearch.db'` / `torsearch.config`.

- [ ] **Step 8: Implement config.py**

`app/torsearch/config.py`:
```python
from pydantic_settings import BaseSettings, SettingsConfigDict


def split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    database_url: str = "postgresql://torsearch:torsearch@postgres:5432/torsearch"
    tor_instances: str = "tor1:9050,tor2:9050,tor3:9050"
    crawler_concurrency: int = 40
    probe_concurrency: int = 60
    max_pages_per_onion: int = 50
    max_depth: int = 3
    max_page_bytes: int = 2_000_000
    store_raw_html: bool = True
    fetch_timeout: float = 45.0
    probe_timeout: float = 30.0
    politeness_delay: float = 1.5
    hub_threshold: int = 20
    tranco_top_n: int = 20_000
    seed_keywords: str = "forum,market,leak,ransomware,wiki,directory,news,bitcoin,hacking,paste,carding,exploit"
    seed_urls: str = ""
    seeds_dir: str = "/seeds"
    blocklist_sources: str = ""
    probe_retention_days: int = 90
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"


def get_settings() -> Settings:
    return Settings()
```

- [ ] **Step 9: Implement db.py**

`app/torsearch/db.py`:
```python
import asyncio
import json
import logging
from importlib import resources

import asyncpg

from torsearch.config import get_settings

log = logging.getLogger(__name__)
MIGRATION_LOCK_ID = 727301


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
        async with conn.transaction():
            await conn.execute(f.read_text())
            await conn.execute("INSERT INTO schema_migrations(name) VALUES ($1)", f.name)
        done.append(f.name)
    return done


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
```

- [ ] **Step 10: Write the schema**

`app/torsearch/migrations/001_init.sql`:
```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE onions (
  id bigserial PRIMARY KEY,
  address text NOT NULL UNIQUE,                 -- 56-char v3 label, no ".onion"
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen_up timestamptz,
  status text NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'up', 'down', 'dead')),
  down_since timestamptz,
  reliability real NOT NULL DEFAULT 0,
  source_count integer NOT NULL DEFAULT 0,
  is_hub boolean NOT NULL DEFAULT false,
  blocked boolean NOT NULL DEFAULT false,
  block_reason text,
  title text,
  favicon_hash integer,
  root_content_hash text,
  root_simhash bigint,
  last_crawled timestamptz,
  next_crawl_at timestamptz NOT NULL DEFAULT now(),
  next_probe_at timestamptz NOT NULL DEFAULT now(),
  locked_until timestamptz
);
CREATE INDEX onions_crawl_idx ON onions (next_crawl_at) WHERE NOT blocked AND status <> 'dead';
CREATE INDEX onions_probe_idx ON onions (next_probe_at) WHERE NOT blocked;
CREATE INDEX onions_favicon_idx ON onions (favicon_hash) WHERE favicon_hash IS NOT NULL;
CREATE INDEX onions_root_hash_idx ON onions (root_content_hash) WHERE root_content_hash IS NOT NULL;

CREATE TABLE onion_sources (
  onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  source text NOT NULL,
  ref_url text,
  first_seen timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (onion_id, source)
);

CREATE TABLE pages (
  id bigserial PRIMARY KEY,
  onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  url text NOT NULL UNIQUE,
  depth smallint NOT NULL DEFAULT 0,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_crawled timestamptz,
  latest_snapshot_id bigint,
  title text,
  tsv tsvector
);
CREATE INDEX pages_onion_idx ON pages (onion_id);
CREATE INDEX pages_tsv_idx ON pages USING gin (tsv);
CREATE INDEX pages_title_trgm_idx ON pages USING gin (title gin_trgm_ops);

CREATE TABLE snapshots (
  id bigserial PRIMARY KEY,
  page_id bigint NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  status_code smallint,
  headers jsonb NOT NULL DEFAULT '{}',
  meta jsonb NOT NULL DEFAULT '{}',
  lang text,
  server text,
  title text,
  body_text text NOT NULL DEFAULT '',
  raw_html bytea,
  content_hash text NOT NULL,
  simhash bigint NOT NULL,
  flags text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX snapshots_page_idx ON snapshots (page_id, fetched_at DESC);
ALTER TABLE pages ADD CONSTRAINT pages_latest_fk
  FOREIGN KEY (latest_snapshot_id) REFERENCES snapshots(id) ON DELETE SET NULL;

CREATE TABLE links (
  from_page_id bigint NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
  to_onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  to_url text NOT NULL,
  anchor text,
  PRIMARY KEY (from_page_id, to_url)
);
CREATE INDEX links_to_onion_idx ON links (to_onion_id);

CREATE TABLE probes (
  id bigserial PRIMARY KEY,
  onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  ts timestamptz NOT NULL DEFAULT now(),
  ok boolean NOT NULL,
  status_code smallint,
  latency_ms integer,
  error text,
  socks_error smallint,
  tor_instance text
);
CREATE INDEX probes_onion_ts_idx ON probes (onion_id, ts DESC);
CREATE INDEX probes_ts_idx ON probes (ts);

CREATE TABLE uptime_daily (
  onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  day date NOT NULL,
  checks integer NOT NULL,
  ok integer NOT NULL,
  PRIMARY KEY (onion_id, day)
);

CREATE TABLE entities (
  id bigserial PRIMARY KEY,
  kind text NOT NULL,
  value text NOT NULL,
  UNIQUE (kind, value)
);
CREATE INDEX entities_value_trgm_idx ON entities USING gin (value gin_trgm_ops);

CREATE TABLE entity_sightings (
  entity_id bigint NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  onion_id bigint NOT NULL REFERENCES onions(id) ON DELETE CASCADE,
  page_id bigint NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (entity_id, page_id)
);
CREATE INDEX entity_sightings_onion_idx ON entity_sightings (onion_id);

CREATE TABLE watchlists (
  id serial PRIMARY KEY,
  name text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('keyword', 'regex', 'fts')),
  pattern text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
  id bigserial PRIMARY KEY,
  watchlist_id integer NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
  snapshot_id bigint NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  seen boolean NOT NULL DEFAULT false,
  UNIQUE (watchlist_id, snapshot_id)
);
CREATE INDEX alerts_unseen_idx ON alerts (created_at DESC) WHERE NOT seen;

CREATE TABLE blocklist_sources (
  id serial PRIMARY KEY,
  location text NOT NULL UNIQUE,                -- URL or file path
  last_loaded timestamptz,
  entry_count integer NOT NULL DEFAULT 0
);

CREATE TABLE blocklist_entries (
  value text NOT NULL,                          -- onion label, or md5/sha256 hex
  algo text NOT NULL CHECK (algo IN ('addr', 'md5', 'sha256')),
  source_id integer REFERENCES blocklist_sources(id) ON DELETE CASCADE,  -- NULL = manual
  PRIMARY KEY (value, algo)
);

CREATE TABLE blocklist_rules (
  id serial PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('keyword', 'regex')),
  pattern text NOT NULL,
  action text NOT NULL CHECK (action IN ('block', 'flag')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE seed_runs (
  source text PRIMARY KEY,
  last_run timestamptz NOT NULL,
  found integer NOT NULL,
  error text
);
```

- [ ] **Step 11: Implement the CLI entry point**

`app/torsearch/__main__.py` (imports are lazy so each service loads only what it needs; modules referenced here are created in later tasks):
```python
import asyncio
import logging
import sys

USAGE = "usage: python -m torsearch {migrate|seeder|crawler|monitor|web}"


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cmd = argv[0] if argv else ""
    if cmd == "migrate":
        from torsearch.db import run_migrate
        asyncio.run(run_migrate())
    elif cmd == "crawler":
        from torsearch.crawler.worker import main as crawler_main
        asyncio.run(crawler_main())
    elif cmd == "monitor":
        from torsearch.monitor.main import main as monitor_main
        asyncio.run(monitor_main())
    elif cmd == "seeder":
        from torsearch.seeder.runner import main as seeder_main
        asyncio.run(seeder_main())
    elif cmd == "web":
        import uvicorn
        uvicorn.run("torsearch.web.app:create_app", factory=True, host="0.0.0.0", port=8080)
    else:
        print(USAGE, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
```

- [ ] **Step 12: Run tests to verify they pass**

Run: `docker compose --profile test run --rm --build test tests/test_db.py tests/test_config.py -v`
Expected: 4 passed.

Also verify the real migration service: `docker compose up migrate` → log line `applied migrations: ['001_init.sql']`, exit code 0. Then `docker compose up migrate` again → `applied migrations: none`.

- [ ] **Step 13: Commit**

```bash
git add .gitignore .env.example docker-compose.yml seeds db tor app
git commit -m "feat: project skeleton, docker infra, config, schema and migrations

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: Onion address validation, extraction, URL normalization

**Files:**
- Create: `app/torsearch/onion.py`
- Test: `app/tests/test_onion.py`

**Interfaces:**
- Produces: `encode_v3(pubkey: bytes) -> str`, `is_valid_v3(label: str) -> bool`, `extract_onions(text: str) -> set[str]`, `onion_host(host: str | None) -> str | None`, `label_of(url: str) -> str | None`, `normalize_url(url: str, base: str | None = None) -> str | None`, `root_url(label: str) -> str`
- Canonical URL form (every later task relies on it): `scheme://<label>.onion[:nondefault-port]/path?query` — lowercase host, subdomains dropped, fragment dropped, empty path becomes `/`.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_onion.py`:
```python
import pytest

from helpers import label
from torsearch.onion import (
    encode_v3, extract_onions, is_valid_v3, label_of, normalize_url, onion_host, root_url,
)

A = label(1)
B = label(2)


def test_encode_v3_is_56_lowercase_chars_ending_in_d():
    assert len(A) == 56 and A == A.lower()
    assert A.endswith("d")  # low 5 bits of version byte 0x03
    assert is_valid_v3(A) and is_valid_v3(B)


def test_encode_v3_rejects_wrong_key_length():
    with pytest.raises(ValueError):
        encode_v3(b"short")


def test_checksum_mismatch_is_rejected():
    mutated = ("a" if A[0] != "a" else "b") + A[1:]
    assert not is_valid_v3(mutated)


def test_rejects_v2_wrong_length_and_bad_alphabet():
    assert not is_valid_v3("expyuzz4wqqyqhjn")      # v2
    assert not is_valid_v3(A + "a")
    assert not is_valid_v3("1" * 56)                  # '1' is not base32


def test_extract_onions_handles_case_subdomains_and_rejects_fakes():
    text = (
        f"visit http://{A.upper()}.onion/x or www.{B}.onion; "
        f"fake {A[:-1]}e.onion and {'a' * 57}.onion"
    )
    assert extract_onions(text) == {A, B}


def test_onion_host_and_label_of():
    assert onion_host(f"www.{A}.onion") == A
    assert onion_host(f"{A}.onion.") == A
    assert onion_host("example.com") is None
    assert onion_host(None) is None
    assert label_of(f"http://{A}.onion/x") == A
    assert root_url(A) == f"http://{A}.onion/"


@pytest.mark.parametrize(
    "raw,expected",
    [
        (f"http://{A}.onion", f"http://{A}.onion/"),
        (f"HTTP://{A.upper()}.ONION:80/a?b=1#frag", f"http://{A}.onion/a?b=1"),
        (f"http://www.{A}.onion/x", f"http://{A}.onion/x"),
        (f"https://{A}.onion:443/", f"https://{A}.onion/"),
        (f"http://{A}.onion:8080/", f"http://{A}.onion:8080/"),
        (f"http://user:pw@{A}.onion/", f"http://{A}.onion/"),
        ("http://example.com/", None),
        (f"mailto:x@{A}.onion", None),
        (f"http://{A[:-1]}e.onion/", None),
        (f"http://{A}.onion:notaport/", None),
        ("http://[::1", None),
    ],
)
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


def test_normalize_resolves_relative_links():
    assert normalize_url("../b", base=f"http://{A}.onion/a/c") == f"http://{A}.onion/b"
    assert normalize_url(" /z#top ", base=f"http://{A}.onion/a") == f"http://{A}.onion/z"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_onion.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.onion'`.

- [ ] **Step 3: Implement onion.py**

`app/torsearch/onion.py`:
```python
"""v3 onion address handling. A 'label' is the 56-char base32 part without '.onion'."""
import base64
import binascii
import hashlib
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

ONION_RE = re.compile(r"(?<![a-z2-7])([a-z2-7]{56})\.onion\b", re.IGNORECASE)
_CHECKSUM_PREFIX = b".onion checksum"
_VERSION = b"\x03"


def encode_v3(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise ValueError("pubkey must be 32 bytes")
    checksum = hashlib.sha3_256(_CHECKSUM_PREFIX + pubkey + _VERSION).digest()[:2]
    return base64.b32encode(pubkey + checksum + _VERSION).decode().lower()


def is_valid_v3(label: str) -> bool:
    if len(label) != 56:
        return False
    try:
        raw = base64.b32decode(label.upper())
    except (binascii.Error, ValueError):
        return False
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != _VERSION:
        return False
    return hashlib.sha3_256(_CHECKSUM_PREFIX + pubkey + version).digest()[:2] == checksum


def extract_onions(text: str) -> set[str]:
    return {m.lower() for m in ONION_RE.findall(text) if is_valid_v3(m.lower())}


def onion_host(host: str | None) -> str | None:
    """Return the v3 label for hosts like 'www.<label>.onion', else None."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    if not host.endswith(".onion"):
        return None
    label = host[: -len(".onion")].rsplit(".", 1)[-1]
    return label if is_valid_v3(label) else None


def label_of(url: str) -> str | None:
    try:
        return onion_host(urlsplit(url).hostname)
    except ValueError:
        return None


def root_url(label: str) -> str:
    return f"http://{label}.onion/"


def normalize_url(url: str, base: str | None = None) -> str | None:
    """Canonical absolute http(s) URL on a valid v3 onion, or None."""
    try:
        url = url.strip()
        if base:
            url = urljoin(base, url)
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    label = onion_host(parts.hostname)
    if not label:
        return None
    default = 80 if parts.scheme == "http" else 443
    netloc = f"{label}.onion" if port in (None, default) else f"{label}.onion:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_onion.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/onion.py app/tests/test_onion.py app/tests/helpers.py
git commit -m "feat: v3 onion validation, extraction and URL normalization

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: HTML / text parsing

**Files:**
- Create: `app/torsearch/parse.py`
- Test: `app/tests/test_parse.py`

**Interfaces:**
- Consumes: `normalize_url` (Task 2)
- Produces: `ParsedPage` dataclass (`title: str`, `meta: dict[str, str]`, `lang: str | None`, `text: str`, `links: list[tuple[str, str]]` = deduplicated (canonical onion URL, anchor text) pairs in document order, `favicon_url: str | None`), `parse_html(html: str, base_url: str) -> ParsedPage`, `parse_text(text: str) -> ParsedPage`, `clean_text(s: str) -> str`
- `text` keeps line structure (one line per text block, whitespace collapsed within lines). Entity extraction (Task 5) relies on this for PGP armor.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_parse.py`:
```python
from helpers import label
from torsearch.parse import clean_text, parse_html, parse_text

A = label(1)
B = label(2)

HTML = f"""<html lang="EN"><head><title> My
 Forum </title>
<meta name="description" content="A test forum">
<meta property="og:title" content="OG">
<meta name="generator" content="phpBB">
<meta charset="utf-8">
<link rel="shortcut icon" href="/fav.ico">
<style>.x{{color:red}}</style></head>
<body><h1>Welcome</h1><script>var secret=1;</script>
<p>Contact   us</p>
<a href="/login">Log in</a><a href="http://{B}.onion/">Other site</a>
<a href="https://example.com/">clearnet</a><a href="/login#top">dup</a><a>no href</a>
</body></html>"""


def test_parse_html_extracts_metadata_text_and_links():
    p = parse_html(HTML, f"http://{A}.onion/index.php")
    assert p.title == "My Forum"
    assert p.meta["description"] == "A test forum"
    assert p.meta["og:title"] == "OG"
    assert p.meta["generator"] == "phpBB"
    assert p.lang == "en"
    assert "Welcome" in p.text and "Contact us" in p.text
    assert "secret" not in p.text and "color" not in p.text
    assert p.links == [
        (f"http://{A}.onion/login", "Log in"),
        (f"http://{B}.onion/", "Other site"),
    ]
    assert p.favicon_url == f"http://{A}.onion/fav.ico"


def test_parse_html_respects_base_href():
    html = f'<head><base href="http://{B}.onion/sub/"></head><a href="x">x</a>'
    assert parse_html(html, f"http://{A}.onion/").links == [(f"http://{B}.onion/sub/x", "x")]


def test_parse_html_tolerates_broken_markup_and_empty_input():
    p = parse_html("<title>x</title><p>unclosed <b>bold", f"http://{A}.onion/")
    assert p.title == "x" and "bold" in p.text
    empty = parse_html("", f"http://{A}.onion/")
    assert empty.title == "" and empty.text == "" and empty.links == []


def test_parse_text_and_clean_text_collapse_whitespace_but_keep_lines():
    assert clean_text("a \t b\n\n\n  c ") == "a b\nc"
    assert parse_text("a  b\n\n\n c ").text == "a b\nc"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_parse.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.parse'`.

- [ ] **Step 3: Implement parse.py**

`app/torsearch/parse.py`:
```python
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from selectolax.parser import HTMLParser

from torsearch.onion import normalize_url

_WS = re.compile(r"[ \t\r\f\v ]+")


@dataclass
class ParsedPage:
    title: str = ""
    meta: dict[str, str] = field(default_factory=dict)
    lang: str | None = None
    text: str = ""
    links: list[tuple[str, str]] = field(default_factory=list)
    favicon_url: str | None = None


def clean_text(s: str) -> str:
    lines = (_WS.sub(" ", line).strip() for line in s.splitlines())
    return "\n".join(line for line in lines if line)


def _one_line(s: str) -> str:
    return " ".join(s.split())


def parse_html(html: str, base_url: str) -> ParsedPage:
    page = ParsedPage()
    if not html.strip():
        return page
    tree = HTMLParser(html)

    title = tree.css_first("title")
    page.title = _one_line(title.text())[:500] if title else ""

    for m in tree.css("meta"):
        attrs = m.attributes
        key = (attrs.get("name") or attrs.get("property") or attrs.get("http-equiv") or "").strip().lower()
        content = attrs.get("content")
        if key and content:
            page.meta[key] = content.strip()[:2000]

    root = tree.css_first("html")
    if root is not None:
        page.lang = (root.attributes.get("lang") or "").strip().lower()[:16] or None

    base = base_url
    base_el = tree.css_first("base[href]")
    if base_el is not None and base_el.attributes.get("href"):
        base = urljoin(base_url, base_el.attributes["href"])

    links: dict[str, str] = {}
    for a in tree.css("a[href]"):
        url = normalize_url(a.attributes.get("href") or "", base=base)
        if url and url not in links:
            links[url] = _one_line(a.text())[:300]
    page.links = list(links.items())

    for link in tree.css("link[rel]"):
        rels = (link.attributes.get("rel") or "").lower().split()
        if "icon" in rels:
            page.favicon_url = normalize_url(link.attributes.get("href") or "", base=base)
            break

    for node in tree.css("script, style, noscript, template"):
        node.decompose()
    body = tree.body or tree.root
    page.text = clean_text(body.text(separator="\n")) if body is not None else ""
    return page


def parse_text(text: str) -> ParsedPage:
    return ParsedPage(text=clean_text(text))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_parse.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/parse.py app/tests/test_parse.py
git commit -m "feat: HTML and text parsing into ParsedPage

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: Hashing — content hash, simhash, favicon hash

**Files:**
- Create: `app/torsearch/hashing.py`
- Test: `app/tests/test_hashing.py`

**Interfaces:**
- Produces: `content_hash(text: str) -> str` (sha256 hex), `simhash64(text: str) -> int` (**signed** 64-bit so it fits Postgres `bigint`), `hamming(a: int, b: int) -> int`, `favicon_hash(data: bytes) -> int` (signed 32-bit MurmurHash3 of base64, Shodan-compatible), `NEAR_DUP_DISTANCE = 6`
- Note: the spec said Hamming ≤ 3 for mirrors. With 3-word shingles, a mirror that differs only by its own onion address in the text typically lands at 3–8 bits, so the plan uses **6**. This is a deliberate adjustment; mention it in the README.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_hashing.py`:
```python
from torsearch.hashing import NEAR_DUP_DISTANCE, content_hash, favicon_hash, hamming, simhash64

DOC = " ".join(f"word{(i * 7919) % 1000}" for i in range(300))


def test_content_hash_is_stable_sha256_hex():
    assert content_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_simhash_is_deterministic_signed_64bit():
    h = simhash64(DOC)
    assert h == simhash64(DOC)
    assert -(2**63) <= h < 2**63
    assert simhash64("") == 0


def test_simhash_near_duplicates_are_close_and_unrelated_are_far():
    near = DOC.replace("word0 ", "changed ", 1)
    other = " ".join(f"other{(i * 104729) % 997}" for i in range(300))
    assert hamming(simhash64(DOC), simhash64(near)) < 12
    assert hamming(simhash64(DOC), simhash64(other)) > 16


def test_hamming_handles_signed_values():
    assert hamming(-1, 0) == 64
    assert hamming(5, 5) == 0


def test_favicon_hash_is_signed_32bit_and_deterministic():
    h = favicon_hash(b"\x00\x01\x02")
    assert h == favicon_hash(b"\x00\x01\x02")
    assert -(2**31) <= h < 2**31


def test_near_dup_distance_constant():
    assert NEAR_DUP_DISTANCE == 6
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_hashing.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.hashing'`.

- [ ] **Step 3: Implement hashing.py**

`app/torsearch/hashing.py`:
```python
import base64
import hashlib
import re

import mmh3

NEAR_DUP_DISTANCE = 6
_TOKEN = re.compile(r"\w+", re.UNICODE)
_MASK64 = (1 << 64) - 1
_MAX_TOKENS = 20_000


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _signed64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


def simhash64(text: str) -> int:
    tokens = [t.lower() for t in _TOKEN.findall(text)[:_MAX_TOKENS]]
    if not tokens:
        return 0
    shingles = [" ".join(tokens[i:i + 3]) for i in range(max(1, len(tokens) - 2))]
    weights = [0] * 64
    for sh in shingles:
        h = int.from_bytes(hashlib.blake2b(sh.encode(), digest_size=8).digest(), "big")
        for i in range(64):
            weights[i] += 1 if (h >> i) & 1 else -1
    value = 0
    for i, w in enumerate(weights):
        if w > 0:
            value |= 1 << i
    return _signed64(value)


def hamming(a: int, b: int) -> int:
    return ((a ^ b) & _MASK64).bit_count()


def favicon_hash(data: bytes) -> int:
    return mmh3.hash(base64.encodebytes(data))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_hashing.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/hashing.py app/tests/test_hashing.py
git commit -m "feat: content hash, simhash and favicon hash

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: OSINT entity extraction

**Files:**
- Create: `app/torsearch/entities.py`
- Test: `app/tests/test_entities.py`

**Interfaces:**
- Consumes: `extract_onions` (Task 2)
- Produces: `ENTITY_KINDS = ("btc", "xmr", "eth", "email", "pgp", "onion", "telegram", "xmpp", "session")`, `extract_entities(text: str) -> set[tuple[str, str]]` returning (kind, normalized value) pairs, `b58check_valid(s) -> bool`, `bech32_valid(addr) -> bool`, `pgp_fingerprint(armor_body: str) -> str | None` (uppercase hex)

- [ ] **Step 1: Write the failing tests**

`app/tests/test_entities.py`:
```python
import base64
import hashlib

from helpers import label
from torsearch.entities import b58check_valid, bech32_valid, extract_entities, pgp_fingerprint

A = label(1)
GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP-173 test vector (lowercased)


def _armored_v4_key() -> tuple[str, str]:
    body = b"\x04" + b"\x5f\x00\x00\x00" + b"\x01" + b"\x00\x08\xff" + b"\x00\x08\x03"
    packet = bytes([0x99]) + len(body).to_bytes(2, "big") + body  # old-format tag 6, 2-byte length
    expected = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    b64 = base64.b64encode(packet).decode()
    armor = (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        "Comment: test key\n"
        f"{b64}\n"
        "=abcd\n"
        "-----END PGP PUBLIC KEY BLOCK-----"
    )
    return armor, expected


def test_validators():
    assert b58check_valid(GENESIS)
    assert not b58check_valid(GENESIS[:-1] + "b")
    assert not b58check_valid("0OIl")
    assert bech32_valid(BECH32) and bech32_valid(BECH32.upper())
    assert not bech32_valid(BECH32[:-1] + "5")
    assert not bech32_valid("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")  # testnet hrp


def test_pgp_fingerprint_parses_v4_public_key_packet():
    armor, expected = _armored_v4_key()
    inner = armor.split("-----BEGIN PGP PUBLIC KEY BLOCK-----")[1].split("-----END")[0]
    assert pgp_fingerprint(inner) == expected
    assert pgp_fingerprint("not base64 !!!") is None


def test_extract_entities_finds_every_kind():
    armor, fp = _armored_v4_key()
    xmr = "4A" + "x" * 93
    text = f"""
    Donate BTC {GENESIS} or {BECH32.upper()} (bad: {GENESIS[:-1]}b)
    XMR: {xmr}
    ETH 0x52908400098527886E0F7030069857D2E4169EE7
    Mail Admin@Mail.Example.com, not an email: logo@2x.png
    Telegram https://t.me/darkchannel and t.me/joinchat/abcdef
    Jabber: alice@xmpp.jp
    Session 05{'a' * 64}
    Mirror: http://{A}.onion/
    {armor}
    """
    found = extract_entities(text)
    assert ("btc", GENESIS) in found
    assert ("btc", BECH32) in found
    assert ("btc", GENESIS[:-1] + "b") not in found
    assert ("xmr", xmr) in found
    assert ("eth", "0x52908400098527886e0f7030069857d2e4169ee7") in found
    assert ("email", "admin@mail.example.com") in found
    assert not any(v == "logo@2x.png" for _, v in found)
    assert ("telegram", "darkchannel") in found
    assert not any(k == "telegram" and v == "joinchat" for k, v in found)
    assert ("xmpp", "alice@xmpp.jp") in found
    assert ("session", "05" + "a" * 64) in found
    assert ("onion", A) in found
    assert ("pgp", fp) in found


def test_extract_entities_on_plain_text_is_empty():
    assert extract_entities("nothing to see here") == set()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_entities.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.entities'`.

- [ ] **Step 3: Implement entities.py**

`app/torsearch/entities.py`:
```python
"""Extract OSINT indicators from page text."""
import base64
import binascii
import hashlib
import re

from torsearch.onion import extract_onions

ENTITY_KINDS = ("btc", "xmr", "eth", "email", "pgp", "onion", "telegram", "xmpp", "session")

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

_BTC_LEGACY = re.compile(r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])")
_BTC_BECH32 = re.compile(r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])", re.IGNORECASE)
_XMR = re.compile(r"(?<![A-Za-z0-9])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![A-Za-z0-9])")
_ETH = re.compile(r"(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}(?![\w-])", re.IGNORECASE)
_TELEGRAM = re.compile(r"(?:t\.me|telegram\.me)/(?!joinchat\b|\+|s/)([A-Za-z][A-Za-z0-9_]{4,31})", re.IGNORECASE)
_XMPP = re.compile(r"(?:xmpp|jabber)\s*[:\-]?\s*([\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24})", re.IGNORECASE)
_SESSION = re.compile(r"(?<![0-9a-fA-F])05[0-9a-f]{64}(?![0-9a-fA-F])")
_PGP = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", re.DOTALL
)
_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")


def b58check_valid(s: str) -> bool:
    n = 0
    for ch in s:
        i = _B58.find(ch)
        if i < 0:
            return False
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


def _polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def bech32_valid(addr: str) -> bool:
    addr = addr.lower()
    hrp, _, data = addr.rpartition("1")
    if hrp != "bc" or len(data) < 6:
        return False
    try:
        values = [_BECH32.index(c) for c in data]
    except ValueError:
        return False
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    return _polymod(expanded + values) in (1, 0x2BC830A3)  # bech32, bech32m


def pgp_fingerprint(armor_body: str) -> str | None:
    lines = [line.strip() for line in armor_body.splitlines()]
    b64 = "".join(
        line for line in lines
        if line and ":" not in line and not (line.startswith("=") and len(line) == 5)
    )
    try:
        data = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(data) < 3 or not data[0] & 0x80:
        return None
    first = data[0]
    if first & 0x40:  # new-format packet header
        tag = first & 0x3F
        l0 = data[1]
        if l0 < 192:
            length, hdr = l0, 2
        elif l0 < 224:
            length, hdr = ((l0 - 192) << 8) + data[2] + 192, 3
        elif l0 == 255:
            length, hdr = int.from_bytes(data[2:6], "big"), 6
        else:
            return None
    else:  # old-format packet header
        tag = (first >> 2) & 0x0F
        size = {0: 1, 1: 2, 2: 4}.get(first & 3)
        if size is None:
            return None
        length, hdr = int.from_bytes(data[1:1 + size], "big"), 1 + size
    body = data[hdr:hdr + length]
    if tag != 6 or not body or len(body) != length:
        return None
    if body[0] == 4:
        return hashlib.sha1(b"\x99" + length.to_bytes(2, "big") + body).hexdigest().upper()
    if body[0] == 6:
        return hashlib.sha256(b"\x9b" + length.to_bytes(4, "big") + body).hexdigest().upper()
    return None


def extract_entities(text: str) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    found |= {("btc", m) for m in _BTC_LEGACY.findall(text) if b58check_valid(m)}
    found |= {("btc", m.lower()) for m in _BTC_BECH32.findall(text) if bech32_valid(m)}
    found |= {("xmr", m) for m in _XMR.findall(text)}
    found |= {("eth", m.lower()) for m in _ETH.findall(text)}
    found |= {
        ("email", m.lower()) for m in _EMAIL.findall(text) if not m.lower().endswith(_IMAGE_SUFFIXES)
    }
    found |= {("telegram", m.lower()) for m in _TELEGRAM.findall(text)}
    found |= {("xmpp", m.lower()) for m in _XMPP.findall(text)}
    found |= {("session", m) for m in _SESSION.findall(text)}
    found |= {("onion", o) for o in extract_onions(text)}
    for block in _PGP.findall(text):
        fp = pgp_fingerprint(block)
        if fp:
            found.add(("pgp", fp))
    return found
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_entities.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/entities.py app/tests/test_entities.py
git commit -m "feat: OSINT entity extraction (crypto, email, pgp, handles, onions)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: Blocklist matcher + TTL cache

**Files:**
- Create: `app/torsearch/blocklist.py`, `app/torsearch/cache.py`
- Test: `app/tests/test_blocklist.py`

**Interfaces:**
- Consumes: `is_valid_v3` (Task 2)
- Produces (blocklist.py): `Rule(id: int, kind: str, pattern: str, action: str)`, `RuleHit(rule_id: int, action: str, pattern: str)`, `parse_entry(line: str) -> tuple[str, str] | None` returning (value, algo) with algo ∈ {"addr", "md5", "sha256"}, `address_keys(label) -> list[tuple[str, str]]`, `class Blocklist(entries=(), rules=())` with `.empty: bool`, `.address_blocked(label) -> bool`, `.check_content(title, text) -> list[RuleHit]`, and `async load_blocklist(conn) -> Blocklist`
- Produces (cache.py): `TTLCache(loader: Callable[[], Awaitable[T]], ttl: float = 300.0, clock=time.monotonic)` with `async get() -> T` and `invalidate()`
- Hashes match either `<label>.onion` or the bare label (Ahmia hashes the full domain).

- [ ] **Step 1: Write the failing tests**

`app/tests/test_blocklist.py`:
```python
import hashlib

from helpers import label
from torsearch.blocklist import Blocklist, Rule, load_blocklist, parse_entry
from torsearch.cache import TTLCache

A = label(1)
B = label(2)


def test_parse_entry_recognises_formats():
    assert parse_entry(f"{A}\n") == (A, "addr")
    assert parse_entry(f"http://www.{A.upper()}.onion/path # comment") == (A, "addr")
    md5 = hashlib.md5(f"{B}.onion".encode()).hexdigest()
    assert parse_entry(md5.upper()) == (md5, "md5")
    sha = hashlib.sha256(b"x").hexdigest()
    assert parse_entry(sha) == (sha, "sha256")
    assert parse_entry("# comment") is None
    assert parse_entry("") is None
    assert parse_entry("garbage") is None


def test_address_blocked_by_address_md5_or_sha256():
    md5_full = hashlib.md5(f"{B}.onion".encode()).hexdigest()
    bl = Blocklist({(A, "addr"), (md5_full, "md5")})
    assert bl.address_blocked(A)
    assert bl.address_blocked(B)
    assert not bl.address_blocked(label(3))
    sha_bare = hashlib.sha256(label(3).encode()).hexdigest()
    assert Blocklist({(sha_bare, "sha256")}).address_blocked(label(3))


def test_empty_blocklist_blocks_nothing():
    bl = Blocklist()
    assert bl.empty
    assert not bl.address_blocked(A)
    assert bl.check_content("anything", "at all") == []


def test_check_content_keyword_uses_word_boundaries_and_regex_rules():
    bl = Blocklist(rules=[
        Rule(1, "keyword", "gun", "flag"),
        Rule(2, "regex", r"bad\s+stuff", "block"),
        Rule(3, "regex", "([unclosed", "block"),  # invalid regex: ignored, not raised
    ])
    assert bl.check_content("", "it has begun") == []
    assert [h.rule_id for h in bl.check_content("Gun shop", "")] == [1]
    hits = bl.check_content("t", "some BAD   stuff here")
    assert [(h.rule_id, h.action) for h in hits] == [(2, "block")]


async def test_load_blocklist_from_db(db):
    async with db.acquire() as c:
        await c.execute("INSERT INTO blocklist_entries(value, algo) VALUES ($1, 'addr')", A)
        await c.execute("INSERT INTO blocklist_rules(kind, pattern, action) VALUES ('keyword', 'foo', 'flag')")
        bl = await load_blocklist(c)
    assert bl.address_blocked(A)
    assert [h.pattern for h in bl.check_content("foo", "")] == ["foo"]


async def test_ttl_cache_reloads_after_ttl_and_on_invalidate():
    now = [0.0]
    calls = []

    async def loader():
        calls.append(1)
        return len(calls)

    cache = TTLCache(loader, ttl=10, clock=lambda: now[0])
    assert await cache.get() == 1
    assert await cache.get() == 1
    now[0] = 11
    assert await cache.get() == 2
    cache.invalidate()
    assert await cache.get() == 3
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_blocklist.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.blocklist'`.

- [ ] **Step 3: Implement cache.py**

`app/torsearch/cache.py`:
```python
import time
from typing import Awaitable, Callable, Generic, TypeVar

T = TypeVar("T")


class TTLCache(Generic[T]):
    """Holds one value produced by an async loader, reloading it after `ttl` seconds."""

    def __init__(self, loader: Callable[[], Awaitable[T]], ttl: float = 300.0, clock=time.monotonic):
        self._loader = loader
        self._ttl = ttl
        self._clock = clock
        self._value: T | None = None
        self._loaded_at: float | None = None

    async def get(self) -> T:
        now = self._clock()
        if self._loaded_at is None or now - self._loaded_at >= self._ttl:
            self._value = await self._loader()
            self._loaded_at = now
        return self._value  # type: ignore[return-value]

    def invalidate(self) -> None:
        self._loaded_at = None
```

- [ ] **Step 4: Implement blocklist.py**

`app/torsearch/blocklist.py`:
```python
"""User-configured blocklist. Ships empty: nothing is filtered unless entries or rules exist."""
import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

from torsearch.onion import is_valid_v3

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Rule:
    id: int
    kind: str      # keyword | regex
    pattern: str
    action: str    # block | flag


@dataclass(frozen=True)
class RuleHit:
    rule_id: int
    action: str
    pattern: str


def parse_entry(line: str) -> tuple[str, str] | None:
    s = line.strip().lower()
    if not s or s.startswith("#"):
        return None
    s = s.split()[0]
    s = s.removeprefix("http://").removeprefix("https://").split("/")[0]
    if s.endswith(".onion"):
        s = s[: -len(".onion")].rsplit(".", 1)[-1]
    if is_valid_v3(s):
        return s, "addr"
    if _HEX32.match(s):
        return s, "md5"
    if _HEX64.match(s):
        return s, "sha256"
    return None


def address_keys(label: str) -> list[tuple[str, str]]:
    forms = (f"{label}.onion", label)
    return (
        [(label, "addr")]
        + [(hashlib.md5(f.encode()).hexdigest(), "md5") for f in forms]
        + [(hashlib.sha256(f.encode()).hexdigest(), "sha256") for f in forms]
    )


class Blocklist:
    def __init__(self, entries: Iterable[tuple[str, str]] = (), rules: Iterable[Rule] = ()):
        self.entries = set(entries)
        self.rules = list(rules)
        self._compiled: list[tuple[Rule, re.Pattern]] = []
        for rule in self.rules:
            if rule.kind == "keyword":
                rx = re.compile(r"\b" + re.escape(rule.pattern) + r"\b", re.IGNORECASE)
            else:
                try:
                    rx = re.compile(rule.pattern, re.IGNORECASE)
                except re.error:
                    continue
            self._compiled.append((rule, rx))

    @property
    def empty(self) -> bool:
        return not self.entries and not self.rules

    def address_blocked(self, label: str) -> bool:
        if not self.entries:
            return False
        return any(key in self.entries for key in address_keys(label))

    def check_content(self, title: str, text: str) -> list[RuleHit]:
        if not self._compiled:
            return []
        haystack = f"{title}\n{text}"
        return [RuleHit(r.id, r.action, r.pattern) for r, rx in self._compiled if rx.search(haystack)]


async def load_blocklist(conn) -> Blocklist:
    entries = {(r["value"], r["algo"]) for r in await conn.fetch("SELECT value, algo FROM blocklist_entries")}
    rules = [
        Rule(r["id"], r["kind"], r["pattern"], r["action"])
        for r in await conn.fetch("SELECT id, kind, pattern, action FROM blocklist_rules ORDER BY id")
    ]
    return Blocklist(entries, rules)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_blocklist.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/torsearch/blocklist.py app/torsearch/cache.py app/tests/test_blocklist.py
git commit -m "feat: configurable (empty by default) blocklist and TTL cache

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: Reliability score + probe scheduling policy

**Files:**
- Create: `app/torsearch/scoring.py`, `app/torsearch/monitor/schedule.py`
- Test: `app/tests/test_scoring.py`, `app/tests/test_schedule.py`

**Interfaces:**
- Produces: `reliability(uptime_ratio: float | None, source_count: int, age_days: float, days_since_up: float | None) -> float` in [0, 1], rounded to 4 places
- Produces: `next_probe_delay(status: str, down_since: datetime | None, now: datetime) -> timedelta`, `next_status(prev_status: str, down_since: datetime | None, ok: bool, now: datetime) -> tuple[str, datetime | None]` (new status, new down_since), `DEAD_AFTER = timedelta(days=30)`

- [ ] **Step 1: Write the failing tests**

`app/tests/test_scoring.py`:
```python
from torsearch.scoring import reliability


def test_perfect_onion_scores_one():
    assert reliability(1.0, 15, 30, 0) == 1.0


def test_never_seen_up_new_single_source_scores_low():
    assert reliability(None, 1, 0, None) == 0.05


def test_score_is_monotonic_in_each_input():
    base = reliability(0.5, 2, 10, 2)
    assert reliability(0.9, 2, 10, 2) > base
    assert reliability(0.5, 8, 10, 2) > base
    assert reliability(0.5, 2, 25, 2) > base
    assert reliability(0.5, 2, 10, 0) > base


def test_score_clamps_negative_and_huge_inputs():
    assert 0.0 <= reliability(0.0, -3, -5, -1) <= 1.0
    assert reliability(1.0, 10_000, 10_000, 0) == 1.0
```

`app/tests/test_schedule.py`:
```python
from datetime import datetime, timedelta, timezone

import pytest

from torsearch.monitor.schedule import next_probe_delay, next_status

NOW = datetime(2026, 9, 23, 12, tzinfo=timezone.utc)
H = timedelta(hours=1)
D = timedelta(days=1)


@pytest.mark.parametrize(
    "status,down_for,expected",
    [
        ("unknown", None, 2 * H),
        ("up", None, 2 * H),
        ("down", 3 * H, 2 * H),
        ("down", 2 * D, 12 * H),
        ("down", 10 * D, D),
        ("dead", 40 * D, 7 * D),
    ],
)
def test_next_probe_delay(status, down_for, expected):
    down_since = None if down_for is None else NOW - down_for
    assert next_probe_delay(status, down_since, NOW) == expected


def test_success_marks_up_and_clears_down_since():
    assert next_status("down", NOW - 3 * D, True, NOW) == ("up", None)


def test_first_failure_starts_down_clock():
    assert next_status("up", None, False, NOW) == ("down", NOW)
    assert next_status("unknown", None, False, NOW) == ("down", NOW)


def test_failure_keeps_original_down_since_and_goes_dead_after_30_days():
    since = NOW - 5 * D
    assert next_status("down", since, False, NOW) == ("down", since)
    old = NOW - 30 * D
    assert next_status("down", old, False, NOW) == ("dead", old)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_scoring.py tests/test_schedule.py -v`
Expected: FAIL, `ModuleNotFoundError`.

- [ ] **Step 3: Implement scoring.py**

`app/torsearch/scoring.py`:
```python
import math


def reliability(
    uptime_ratio: float | None, source_count: int, age_days: float, days_since_up: float | None
) -> float:
    """0..1 score: 45% 30-day uptime, 20% independent sources, 10% age, 25% recency of last up."""
    u = min(1.0, max(0.0, uptime_ratio)) if uptime_ratio is not None else 0.0
    s = min(1.0, math.log2(1 + max(0, source_count)) / 4)  # 15+ sources -> 1.0
    a = min(1.0, max(0.0, age_days) / 30)
    r = 0.0 if days_since_up is None else math.exp(-max(0.0, days_since_up) / 7)
    return round(0.45 * u + 0.20 * s + 0.10 * a + 0.25 * r, 4)
```

- [ ] **Step 4: Implement monitor/schedule.py**

`app/torsearch/monitor/schedule.py`:
```python
from datetime import datetime, timedelta

DEAD_AFTER = timedelta(days=30)


def next_probe_delay(status: str, down_since: datetime | None, now: datetime) -> timedelta:
    if status in ("up", "unknown") or down_since is None:
        return timedelta(hours=2)
    down_for = now - down_since
    if down_for < timedelta(days=1):
        return timedelta(hours=2)
    if down_for < timedelta(days=7):
        return timedelta(hours=12)
    if down_for < DEAD_AFTER:
        return timedelta(days=1)
    return timedelta(days=7)


def next_status(
    prev_status: str, down_since: datetime | None, ok: bool, now: datetime
) -> tuple[str, datetime | None]:
    if ok:
        return "up", None
    since = down_since or now
    return ("dead" if now - since >= DEAD_AFTER else "down"), since
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_scoring.py tests/test_schedule.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/torsearch/scoring.py app/torsearch/monitor/schedule.py app/tests/test_scoring.py app/tests/test_schedule.py
git commit -m "feat: reliability score and adaptive probe schedule

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---
### Task 8: Tor SOCKS pool + fetcher

**Files:**
- Create: `app/torsearch/tor_pool.py`, `app/torsearch/fetch.py`
- Modify: `app/tests/helpers.py` (append `make_fetcher`)
- Test: `app/tests/test_tor_pool.py`, `app/tests/test_fetch.py`

**Interfaces:**
- Consumes: `split_csv` (Task 1)
- Produces (tor_pool.py): `TorEndpoint(name: str, host: str, port: int)`, `TorPool(endpoints: list[TorEndpoint], clock=time.monotonic)` with `from_setting(value: str) -> TorPool`, `pick(key: str, exclude: frozenset[str] = frozenset()) -> TorEndpoint`, `report(ep, tor_ok: bool)`, `proxy_url(ep, isolation_key) -> str` (staticmethod), `FAILURE_LIMIT = 5`, `COOLDOWN = 60.0`
- Produces (fetch.py): `TEXT_TYPES`, `TOR_SOCKS_ERRORS: dict[int, str]`, `FetchResult` (fields `url, final_url, status, headers (lowercase keys), content_type, body, error, socks_error, redirect_to, latency_ms, tor_instance`; property `reachable` = any HTTP status received; method `text()`), `classify_exception(exc) -> tuple[str, int | None, bool]` (error, socks code, tor_ok), `Fetcher(pool, *, timeout, max_bytes, user_agent, transport_factory=socks_transport)` with `session(isolation_key, exclude=frozenset()) -> FetchSession`, and `FetchSession` (async context manager; attribute `ep`; `async get(url, *, allow_types=TEXT_TYPES, max_bytes=None, same_host_only=True, max_redirects=5) -> FetchResult`)
- Error values: `timeout`, `socks`, `tor_unreachable`, `http_error`, `too_large`, `bad_content_type`, `redirect_loop`. `too_large` keeps the first `max_bytes` bytes in `body`.
- Test helper: `make_fetcher(handler, *, names=("t1",), max_bytes=10_000, used=None) -> Fetcher` that serves every request from `httpx.MockTransport(handler)` and appends each session's endpoint name to `used`.

- [ ] **Step 1: Write the failing tests**

Append to `app/tests/helpers.py`:
```python
import httpx

from torsearch.fetch import Fetcher
from torsearch.tor_pool import TorEndpoint, TorPool


def make_fetcher(handler, *, names=("t1",), max_bytes=10_000, used=None) -> Fetcher:
    """Fetcher whose every session is served by httpx.MockTransport(handler)."""
    pool = TorPool([TorEndpoint(n, n, 9050) for n in names])

    def factory(ep, key):
        if used is not None:
            used.append(ep.name)
        return httpx.MockTransport(handler)

    return Fetcher(pool, timeout=5, max_bytes=max_bytes, user_agent="test", transport_factory=factory)
```
(Move the new imports to the top of `helpers.py` next to the existing import.)

`app/tests/test_tor_pool.py`:
```python
import pytest

from torsearch.tor_pool import TorEndpoint, TorPool


def make_pool(now):
    return TorPool([TorEndpoint(n, n, 9050) for n in ("t1", "t2", "t3")], clock=lambda: now[0])


def test_from_setting_parses_hosts_and_ports():
    pool = TorPool.from_setting("tor1:9050, tor2:9051,tor3")
    assert [(e.name, e.host, e.port) for e in pool.endpoints] == [
        ("tor1", "tor1", 9050), ("tor2", "tor2", 9051), ("tor3", "tor3", 9050)
    ]
    with pytest.raises(ValueError):
        TorPool.from_setting(" , ")


def test_pick_is_consistent_per_key_and_honours_exclude():
    pool = make_pool([0.0])
    first = pool.pick("some-onion")
    assert all(pool.pick("some-onion") is first for _ in range(5))
    other = pool.pick("some-onion", exclude=frozenset({first.name}))
    assert other.name != first.name
    assert {pool.pick(f"k{i}").name for i in range(100)} == {"t1", "t2", "t3"}


def test_failing_endpoint_cools_down_then_recovers():
    now = [0.0]
    pool = make_pool(now)
    bad = pool.endpoints[0]
    for _ in range(TorPool.FAILURE_LIMIT):
        pool.report(bad, tor_ok=False)
    assert all(pool.pick(f"k{i}").name != bad.name for i in range(100))
    now[0] = TorPool.COOLDOWN + 1
    assert any(pool.pick(f"k{i}").name == bad.name for i in range(100))


def test_success_resets_failure_count():
    pool = make_pool([0.0])
    ep = pool.endpoints[0]
    for _ in range(TorPool.FAILURE_LIMIT - 1):
        pool.report(ep, tor_ok=False)
    pool.report(ep, tor_ok=True)
    pool.report(ep, tor_ok=False)
    assert ep.consecutive_failures == 1 and ep.cooldown_until == 0.0


def test_proxy_url_has_stable_isolation_username():
    ep = TorEndpoint("tor1", "tor1", 9050)
    url = TorPool.proxy_url(ep, "abc")
    assert url.startswith("socks5://") and url.endswith(":x@tor1:9050")
    assert url == TorPool.proxy_url(ep, "abc") != TorPool.proxy_url(ep, "abd")
```

`app/tests/test_fetch.py`:
```python
import httpx
from python_socks import ProxyConnectionError, ProxyError

from helpers import label, make_fetcher
from torsearch.fetch import classify_exception

A = label(1)
B = label(2)
ROOT = f"http://{A}.onion/"


async def fetch(handler, url=ROOT, max_bytes=10_000, **kw):
    fetcher = make_fetcher(handler, max_bytes=max_bytes)
    async with fetcher.session(A) as s:
        return await s.get(url, **kw)


async def test_ok_html_response():
    def handler(req):
        return httpx.Response(
            200, headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx"},
            content=b"<title>hi</title>",
        )
    r = await fetch(handler)
    assert r.status == 200 and r.error is None and r.reachable
    assert r.content_type == "text/html"
    assert r.headers["server"] == "nginx"
    assert r.text() == "<title>hi</title>"
    assert r.url == ROOT and r.tor_instance == "t1" and r.latency_ms >= 0


async def test_non_text_content_is_not_downloaded():
    r = await fetch(lambda req: httpx.Response(200, headers={"content-type": "image/png"}, content=b"\x89PNG"))
    assert r.error == "bad_content_type" and r.body == b"" and r.reachable


async def test_any_type_allowed_when_allow_types_is_none():
    r = await fetch(
        lambda req: httpx.Response(200, headers={"content-type": "image/png"}, content=b"\x89PNG"),
        allow_types=None,
    )
    assert r.error is None and r.body == b"\x89PNG"


async def test_too_large_keeps_truncated_prefix_and_flags_error():
    r = await fetch(
        lambda req: httpx.Response(200, headers={"content-type": "text/html"}, content=b"x" * 3000),
        max_bytes=1000,
    )
    assert r.error == "too_large" and len(r.body) == 1000


async def test_text_decodes_declared_charset():
    r = await fetch(lambda req: httpx.Response(
        200, headers={"content-type": "text/html; charset=iso-8859-1"}, content="café".encode("latin-1")
    ))
    assert r.text() == "café"


async def test_text_falls_back_to_utf8_on_unknown_charset():
    r = await fetch(lambda req: httpx.Response(
        200, headers={"content-type": "text/html; charset=x-bogus"}, content=b"ok\xff"
    ))
    assert r.text().startswith("ok")


async def test_same_host_redirect_followed_cross_host_reported():
    def handler(req):
        if req.url.path == "/":
            return httpx.Response(302, headers={"location": "/home"})
        return httpx.Response(302, headers={"location": f"http://{B}.onion/"})
    r = await fetch(handler)
    assert r.status == 302
    assert r.redirect_to == f"http://{B}.onion/"
    assert r.final_url == f"http://{A}.onion/home"
    assert r.error is None


async def test_redirect_loop_is_flagged():
    r = await fetch(lambda req: httpx.Response(302, headers={"location": "/"}))
    assert r.error == "redirect_loop"


async def test_max_redirects_zero_returns_redirect_without_error():
    r = await fetch(lambda req: httpx.Response(301, headers={"location": "/x"}), max_redirects=0)
    assert r.status == 301 and r.error is None


async def test_timeout_is_classified():
    def handler(req):
        raise httpx.ConnectTimeout("slow")
    r = await fetch(handler)
    assert r.error == "timeout" and not r.reachable


async def test_tor_extended_socks_error_code_is_recorded():
    def handler(req):
        raise ProxyError("Unknown error", 0xF0)
    r = await fetch(handler)
    assert r.error == "socks" and r.socks_error == 0xF0 and not r.reachable


def test_classify_walks_exception_chain():
    try:
        try:
            raise ProxyConnectionError("no tor")
        except ProxyConnectionError as inner:
            raise httpx.ConnectError("wrapped") from inner
    except httpx.ConnectError as outer:
        assert classify_exception(outer) == ("tor_unreachable", None, False)
    assert classify_exception(ValueError("x")) == ("http_error", None, True)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_tor_pool.py tests/test_fetch.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.fetch'` / `torsearch.tor_pool`.

- [ ] **Step 3: Implement tor_pool.py**

`app/torsearch/tor_pool.py`:
```python
import hashlib
import time
from dataclasses import dataclass

from torsearch.config import split_csv


@dataclass
class TorEndpoint:
    name: str
    host: str
    port: int
    consecutive_failures: int = 0
    cooldown_until: float = 0.0

    def healthy(self, now: float) -> bool:
        return now >= self.cooldown_until


class TorPool:
    """Tor SOCKS endpoints. The same key maps to the same healthy endpoint."""

    FAILURE_LIMIT = 5
    COOLDOWN = 60.0

    def __init__(self, endpoints: list[TorEndpoint], clock=time.monotonic):
        if not endpoints:
            raise ValueError("at least one Tor endpoint is required")
        self.endpoints = endpoints
        self.clock = clock

    @classmethod
    def from_setting(cls, value: str) -> "TorPool":
        eps = []
        for item in split_csv(value):
            host, _, port = item.partition(":")
            eps.append(TorEndpoint(name=host, host=host, port=int(port or 9050)))
        if not eps:
            raise ValueError("TOR_INSTANCES is empty")
        return cls(eps)

    def pick(self, key: str, exclude: frozenset[str] = frozenset()) -> TorEndpoint:
        now = self.clock()
        candidates = (
            [e for e in self.endpoints if e.name not in exclude and e.healthy(now)]
            or [e for e in self.endpoints if e.name not in exclude]
            or self.endpoints
        )
        idx = int.from_bytes(hashlib.sha1(key.encode()).digest()[:4], "big") % len(candidates)
        return candidates[idx]

    def report(self, ep: TorEndpoint, tor_ok: bool) -> None:
        if tor_ok:
            ep.consecutive_failures = 0
            return
        ep.consecutive_failures += 1
        if ep.consecutive_failures >= self.FAILURE_LIMIT:
            ep.cooldown_until = self.clock() + self.COOLDOWN
            ep.consecutive_failures = 0

    @staticmethod
    def proxy_url(ep: TorEndpoint, isolation_key: str) -> str:
        # IsolateSOCKSAuth: a distinct username gets a distinct circuit.
        user = hashlib.sha1(isolation_key.encode()).hexdigest()[:16]
        return f"socks5://{user}:x@{ep.host}:{ep.port}"
```

- [ ] **Step 4: Implement fetch.py**

`app/torsearch/fetch.py`:
```python
"""HTTP fetching through the Tor SOCKS pool with size caps and error classification."""
import re
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx
from httpx_socks import AsyncProxyTransport
from python_socks import ProxyConnectionError, ProxyError, ProxyTimeoutError

from torsearch.tor_pool import TorEndpoint, TorPool

TEXT_TYPES = frozenset({"text/html", "application/xhtml+xml", "text/plain"})
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
TOR_SOCKS_ERRORS = {
    0xF0: "onion descriptor not found",
    0xF1: "onion descriptor invalid",
    0xF2: "introduction failed",
    0xF3: "rendezvous failed",
    0xF4: "missing client auth",
    0xF5: "wrong client auth",
    0xF6: "invalid onion address",
    0xF7: "introduction timed out",
}
_CHARSET = re.compile(r"charset=[\"']?([\w.:-]+)", re.IGNORECASE)


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    body: bytes = b""
    error: str | None = None
    socks_error: int | None = None
    redirect_to: str | None = None
    latency_ms: int = 0
    tor_instance: str = ""

    @property
    def reachable(self) -> bool:
        return self.status is not None

    def text(self) -> str:
        m = _CHARSET.search(self.headers.get("content-type", ""))
        charset = m.group(1) if m else "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


def classify_exception(exc: BaseException) -> tuple[str, int | None, bool]:
    """Return (error, socks_code, tor_ok). tor_ok=False means the Tor instance itself failed."""
    seen: set[int] = set()
    e: BaseException | None = exc
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        if isinstance(e, ProxyConnectionError):
            return "tor_unreachable", None, False
        if isinstance(e, ProxyTimeoutError):
            return "timeout", None, True
        if isinstance(e, ProxyError):
            return "socks", getattr(e, "error_code", None), True
        if isinstance(e, (httpx.TimeoutException, TimeoutError)):
            return "timeout", None, True
        e = e.__cause__ or e.__context__
    return "http_error", None, True


TransportFactory = Callable[[TorEndpoint, str], httpx.AsyncBaseTransport]


def socks_transport(ep: TorEndpoint, isolation_key: str) -> httpx.AsyncBaseTransport:
    # verify=False: onion HTTPS certificates are almost always self-signed.
    return AsyncProxyTransport.from_url(TorPool.proxy_url(ep, isolation_key), rdns=True, verify=False)


class Fetcher:
    def __init__(
        self, pool: TorPool, *, timeout: float, max_bytes: int, user_agent: str,
        transport_factory: TransportFactory = socks_transport,
    ):
        self.pool = pool
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self.transport_factory = transport_factory

    def session(self, isolation_key: str, exclude: frozenset[str] = frozenset()) -> "FetchSession":
        ep = self.pool.pick(isolation_key, exclude)
        client = httpx.AsyncClient(
            transport=self.transport_factory(ep, isolation_key),
            timeout=self.timeout,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
            },
            follow_redirects=False,
        )
        return FetchSession(self.pool, ep, client, self.max_bytes)


class FetchSession:
    """One circuit (endpoint + isolation key) reused for several requests."""

    def __init__(self, pool: TorPool, ep: TorEndpoint, client: httpx.AsyncClient, max_bytes: int):
        self.pool = pool
        self.ep = ep
        self.client = client
        self.max_bytes = max_bytes

    async def __aenter__(self) -> "FetchSession":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.client.aclose()

    async def get(
        self, url: str, *, allow_types: frozenset[str] | None = TEXT_TYPES, max_bytes: int | None = None,
        same_host_only: bool = True, max_redirects: int = 5,
    ) -> FetchResult:
        started = time.monotonic()
        current = url
        res: FetchResult | None = None
        for hop in range(max_redirects + 1):
            try:
                res = await self._get_once(current, allow_types, max_bytes or self.max_bytes)
            except Exception as exc:  # noqa: BLE001 - every failure becomes a classified result
                error, code, tor_ok = classify_exception(exc)
                self.pool.report(self.ep, tor_ok)
                res = FetchResult(url=url, final_url=current, error=error, socks_error=code)
                break
            self.pool.report(self.ep, True)
            location = res.headers.get("location")
            if res.status not in REDIRECT_CODES or not location:
                break
            target = urljoin(current, location)
            if same_host_only and urlsplit(target).hostname != urlsplit(current).hostname:
                res.redirect_to = target
                break
            if hop == max_redirects:
                if max_redirects:
                    res.error = "redirect_loop"
                break
            current = target
        assert res is not None
        res.url = url
        res.latency_ms = int((time.monotonic() - started) * 1000)
        res.tor_instance = self.ep.name
        return res

    async def _get_once(self, url: str, allow_types, max_bytes: int) -> FetchResult:
        async with self.client.stream("GET", url) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            res = FetchResult(
                url=url, final_url=str(r.url), status=r.status_code, headers=headers, content_type=ctype
            )
            if r.status_code in REDIRECT_CODES:
                return res
            if allow_types is not None and ctype and ctype not in allow_types:
                res.error = "bad_content_type"
                return res
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    res.error = "too_large"
                    res.body = bytes(buf[:max_bytes])
                    return res
            res.body = bytes(buf)
            return res
```

Note on `verify=False`: with the pinned `httpx-socks<0.10` / `httpx<0.28`, `AsyncProxyTransport` accepts `verify`. If `from_url` rejects it, check `python -c "import inspect, httpx_socks; print(inspect.signature(httpx_socks.AsyncProxyTransport.__init__))"` inside the container and pass an `ssl.SSLContext` with `check_hostname=False, verify_mode=ssl.CERT_NONE` through the parameter it lists.

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_tor_pool.py tests/test_fetch.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/torsearch/tor_pool.py app/torsearch/fetch.py app/tests/helpers.py app/tests/test_tor_pool.py app/tests/test_fetch.py
git commit -m "feat: Tor SOCKS pool with circuit isolation and capped fetcher

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 9: Store — shared DB write helpers

**Files:**
- Create: `app/torsearch/store.py`
- Modify: `app/tests/helpers.py` (append `onion_id`, `seed_page`)
- Test: `app/tests/test_store.py`

**Interfaces:**
- Consumes: `Blocklist` (Task 6), `is_valid_v3`, `label_of` (Task 2), `ParsedPage` (Task 3)
- Produces:
  - `register_onions(conn, items: Iterable[tuple[str, str, str | None]], blocklist: Blocklist) -> int`: items are (label, source, ref_url). Invalid or blocklisted labels are skipped. Returns the number of **new** onions. `source_count` is **not** updated here; `refresh_source_counts` (Task 13) does that, which avoids hot-row lock contention between crawler workers.
  - `onion_ids(conn, labels: Iterable[str]) -> dict[str, int]`
  - `upsert_page(conn, onion_id: int, url: str, depth: int) -> tuple[int, str | None]`: (page_id, latest content_hash or None)
  - `save_snapshot(conn, page_id, *, status: int | None, headers: dict, parsed: ParsedPage, raw_html: bytes | None, content_hash: str, simhash: int, flags: list[str]) -> int`: inserts a snapshot, updates `pages.latest_snapshot_id/title/last_crawled/tsv`
  - `touch_page(conn, page_id) -> None`
  - `replace_links(conn, page_id, links: list[tuple[str, str]], ids: dict[str, int]) -> None`
  - `save_entities(conn, onion_id, page_id, entities: set[tuple[str, str]]) -> None`
  - `block_onion(conn, onion_id, reason: str) -> None`: sets blocked and purges its pages (cascades to snapshots, links, sightings, alerts)
  - `apply_address_blocklist(conn, blocklist) -> int`
- `tsv` weights: title A, meta description (`description` or `og:description`) B, body (first 200,000 chars) C, using the `english` config.
- Test helpers: `onion_id(pool, label) -> int` (registers if needed), `seed_page(pool, label, *, path="/", title="T", text="body", depth=0, meta=None, lang="en") -> tuple[int, int, int]` (onion_id, page_id, snapshot_id)

- [ ] **Step 1: Write the failing tests**

Append to `app/tests/helpers.py`:
```python
from torsearch.blocklist import Blocklist
from torsearch.hashing import content_hash, simhash64
from torsearch.parse import ParsedPage
from torsearch.store import register_onions, save_snapshot, upsert_page


async def onion_id(pool, lbl: str) -> int:
    async with pool.acquire() as c:
        await register_onions(c, [(lbl, "test", None)], Blocklist())
        return await c.fetchval("SELECT id FROM onions WHERE address = $1", lbl)


async def seed_page(pool, lbl, *, path="/", title="T", text="body", depth=0, meta=None, lang="en"):
    oid = await onion_id(pool, lbl)
    async with pool.acquire() as c:
        pid, _ = await upsert_page(c, oid, f"http://{lbl}.onion{path}", depth)
        parsed = ParsedPage(title=title, text=text, meta=meta or {}, lang=lang)
        sid = await save_snapshot(
            c, pid, status=200, headers={"server": "nginx"}, parsed=parsed, raw_html=None,
            content_hash=content_hash(title + "\n" + text), simhash=simhash64(text), flags=[],
        )
    return oid, pid, sid
```
(Move imports to the top of `helpers.py`.)

`app/tests/test_store.py`:
```python
import hashlib

from helpers import label, onion_id, seed_page
from torsearch.blocklist import Blocklist
from torsearch.parse import ParsedPage
from torsearch.store import (
    apply_address_blocklist, block_onion, onion_ids, register_onions, replace_links,
    save_entities, save_snapshot, touch_page, upsert_page,
)

A, B, C = label(1), label(2), label(3)


async def test_register_onions_validates_dedupes_and_records_sources(db):
    async with db.acquire() as c:
        new = await register_onions(c, [
            (A, "s1", "http://ref/1"), (A.upper(), "s2", None), (B, "s1", None),
            ("notanonion", "s1", None), (A, "s1", "dup"),
        ], Blocklist())
        assert new == 2
        assert await register_onions(c, [(A, "s3", None)], Blocklist()) == 0
        sources = await c.fetch(
            "SELECT source, ref_url FROM onion_sources s JOIN onions o ON o.id = s.onion_id "
            "WHERE o.address = $1 ORDER BY source", A,
        )
    assert [(r["source"], r["ref_url"]) for r in sources] == [("s1", "http://ref/1"), ("s2", None), ("s3", None)]


async def test_register_onions_skips_blocklisted(db):
    bl = Blocklist({(hashlib.md5(f"{B}.onion".encode()).hexdigest(), "md5")})
    async with db.acquire() as c:
        assert await register_onions(c, [(A, "s", None), (B, "s", None)], bl) == 1
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 0


async def test_upsert_page_and_snapshot_make_page_searchable(db):
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        pid, latest = await upsert_page(c, oid, f"http://{A}.onion/", 0)
        assert latest is None
        parsed = ParsedPage(title="Carding Forum", text="fresh dumps daily", meta={"description": "cc shop"}, lang="en")
        sid = await save_snapshot(
            c, pid, status=200, headers={"server": "nginx"}, parsed=parsed, raw_html=b"<html>",
            content_hash="h1", simhash=-5, flags=["rule:1"],
        )
        pid2, latest2 = await upsert_page(c, oid, f"http://{A}.onion/", 2)
        assert (pid2, latest2) == (pid, "h1")
        row = await c.fetchrow("SELECT * FROM snapshots WHERE id = $1", sid)
        assert row["server"] == "nginx" and row["simhash"] == -5 and row["flags"] == ["rule:1"]
        assert row["meta"] == {"description": "cc shop"} and row["lang"] == "en"
        page = await c.fetchrow("SELECT * FROM pages WHERE id = $1", pid)
        assert page["latest_snapshot_id"] == sid and page["title"] == "Carding Forum" and page["depth"] == 0
        for q in ("carding", "dumps", "shop"):
            assert await c.fetchval(
                "SELECT count(*) FROM pages WHERE tsv @@ websearch_to_tsquery('english', $1)", q
            ) == 1
        await touch_page(c, pid)


async def test_replace_links_and_entities_are_idempotent(db):
    _, pid, _ = await seed_page(db, A)
    await onion_id(db, B)
    async with db.acquire() as c:
        ids = await onion_ids(c, [B, C])
        assert list(ids) == [B]
        links = [(f"http://{B}.onion/x", "x"), (f"http://{C}.onion/", "unknown onion")]
        await replace_links(c, pid, links, ids)
        await replace_links(c, pid, links, ids)
        assert await c.fetchval("SELECT count(*) FROM links WHERE from_page_id = $1", pid) == 1
        oid = await c.fetchval("SELECT onion_id FROM pages WHERE id = $1", pid)
        ents = {("email", "a@b.com"), ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")}
        await save_entities(c, oid, pid, ents)
        await save_entities(c, oid, pid, ents)
        await save_entities(c, oid, pid, set())
        assert await c.fetchval("SELECT count(*) FROM entities") == 2
        assert await c.fetchval("SELECT count(*) FROM entity_sightings") == 2


async def test_block_onion_purges_content_and_apply_blocklist(db):
    oid, _, _ = await seed_page(db, A)
    await seed_page(db, B)
    async with db.acquire() as c:
        await block_onion(c, oid, "manual")
        row = await c.fetchrow("SELECT blocked, block_reason FROM onions WHERE id = $1", oid)
        assert row["blocked"] and row["block_reason"] == "manual"
        assert await c.fetchval("SELECT count(*) FROM pages WHERE onion_id = $1", oid) == 0
        n = await apply_address_blocklist(c, Blocklist({(B, "addr")}))
        assert n == 1
        assert await c.fetchval("SELECT blocked FROM onions WHERE address = $1", B)
        assert await apply_address_blocklist(c, Blocklist()) == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_store.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.store'`.

- [ ] **Step 3: Implement store.py**

`app/torsearch/store.py`:
```python
"""Database write helpers shared by the crawler, seeder and web admin."""
from typing import Iterable

from torsearch.blocklist import Blocklist
from torsearch.onion import is_valid_v3, label_of
from torsearch.parse import ParsedPage

TSV_MAX_CHARS = 200_000


async def register_onions(conn, items: Iterable[tuple[str, str, str | None]], blocklist: Blocklist) -> int:
    rows: dict[tuple[str, str], str | None] = {}
    for label, source, ref in items:
        label = label.lower()
        if not is_valid_v3(label) or blocklist.address_blocked(label):
            continue
        rows.setdefault((label, source), ref)
    if not rows:
        return 0
    labels = sorted({lbl for lbl, _ in rows})
    async with conn.transaction():
        inserted = await conn.fetch(
            "INSERT INTO onions(address) SELECT unnest($1::text[]) ON CONFLICT (address) DO NOTHING RETURNING id",
            labels,
        )
        ids = await onion_ids(conn, labels)
        await conn.executemany(
            "INSERT INTO onion_sources(onion_id, source, ref_url) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            [(ids[lbl], src, ref) for (lbl, src), ref in sorted(rows.items())],
        )
    return len(inserted)


async def onion_ids(conn, labels: Iterable[str]) -> dict[str, int]:
    labels = list(labels)
    if not labels:
        return {}
    rows = await conn.fetch("SELECT address, id FROM onions WHERE address = ANY($1::text[])", labels)
    return {r["address"]: r["id"] for r in rows}


async def upsert_page(conn, onion_id: int, url: str, depth: int) -> tuple[int, str | None]:
    row = await conn.fetchrow(
        """
        INSERT INTO pages(onion_id, url, depth) VALUES ($1, $2, $3)
        ON CONFLICT (url) DO UPDATE SET depth = LEAST(pages.depth, EXCLUDED.depth)
        RETURNING id, (SELECT content_hash FROM snapshots s WHERE s.id = pages.latest_snapshot_id) AS latest_hash
        """,
        onion_id, url, depth,
    )
    return row["id"], row["latest_hash"]


async def save_snapshot(
    conn, page_id: int, *, status: int | None, headers: dict, parsed: ParsedPage,
    raw_html: bytes | None, content_hash: str, simhash: int, flags: list[str],
) -> int:
    description = parsed.meta.get("description") or parsed.meta.get("og:description") or ""
    sid = await conn.fetchval(
        """
        INSERT INTO snapshots(page_id, status_code, headers, meta, lang, server, title, body_text,
                              raw_html, content_hash, simhash, flags)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id
        """,
        page_id, status, headers, parsed.meta, parsed.lang, (headers.get("server") or "")[:200] or None,
        parsed.title, parsed.text, raw_html, content_hash, simhash, flags,
    )
    await conn.execute(
        f"""
        UPDATE pages SET latest_snapshot_id = $2, title = $3, last_crawled = now(),
          tsv = setweight(to_tsvector('english', coalesce($3, '')), 'A')
             || setweight(to_tsvector('english', $4), 'B')
             || setweight(to_tsvector('english', left($5, {TSV_MAX_CHARS})), 'C')
        WHERE id = $1
        """,
        page_id, sid, parsed.title, description, parsed.text,
    )
    return sid


async def touch_page(conn, page_id: int) -> None:
    await conn.execute("UPDATE pages SET last_crawled = now() WHERE id = $1", page_id)


async def replace_links(conn, page_id: int, links: list[tuple[str, str]], ids: dict[str, int]) -> None:
    await conn.execute("DELETE FROM links WHERE from_page_id = $1", page_id)
    rows = [(page_id, ids[lbl], url, anchor) for url, anchor in links if (lbl := label_of(url)) in ids]
    if rows:
        await conn.executemany(
            "INSERT INTO links(from_page_id, to_onion_id, to_url, anchor) VALUES ($1, $2, $3, $4) "
            "ON CONFLICT DO NOTHING",
            rows,
        )


async def save_entities(conn, onion_id: int, page_id: int, entities: set[tuple[str, str]]) -> None:
    if not entities:
        return
    kinds, values = map(list, zip(*sorted(entities)))
    await conn.execute(
        "INSERT INTO entities(kind, value) SELECT * FROM unnest($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
        kinds, values,
    )
    await conn.execute(
        """
        INSERT INTO entity_sightings(entity_id, onion_id, page_id)
        SELECT e.id, $3, $4 FROM entities e
        JOIN unnest($1::text[], $2::text[]) AS t(kind, value) USING (kind, value)
        ON CONFLICT (entity_id, page_id) DO UPDATE SET last_seen = now()
        """,
        kinds, values, onion_id, page_id,
    )


async def block_onion(conn, onion_id: int, reason: str) -> None:
    async with conn.transaction():
        await conn.execute(
            "UPDATE onions SET blocked = true, block_reason = $2, title = NULL, root_content_hash = NULL, "
            "root_simhash = NULL, favicon_hash = NULL, locked_until = NULL WHERE id = $1",
            onion_id, reason,
        )
        await conn.execute("DELETE FROM pages WHERE onion_id = $1", onion_id)


async def apply_address_blocklist(conn, blocklist: Blocklist) -> int:
    if not blocklist.entries:
        return 0
    rows = await conn.fetch("SELECT id, address FROM onions WHERE NOT blocked")
    hits = [r["id"] for r in rows if blocklist.address_blocked(r["address"])]
    for oid in hits:
        await block_onion(conn, oid, "blocklist")
    return len(hits)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_store.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/store.py app/tests/helpers.py app/tests/test_store.py
git commit -m "feat: shared DB write helpers for onions, pages, snapshots, entities

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 10: Watchlists → alerts

**Files:**
- Create: `app/torsearch/watchlists.py`
- Test: `app/tests/test_watchlists.py`

**Interfaces:**
- Produces: `Watchlist(id: int, name: str, kind: str, pattern: str)` (kind ∈ keyword|regex|fts), `match_local(watchlists, text) -> list[int]` (keyword = case-insensitive substring; regex = case-insensitive `re.search`; invalid regex ignored), `async evaluate(conn, snapshot_id: int, text: str, watchlists: list[Watchlist]) -> list[int]` (inserts alerts, returns sorted matched ids; fts uses `websearch_to_tsquery('english', pattern)`), `async load_watchlists(conn) -> list[Watchlist]` (enabled only)

- [ ] **Step 1: Write the failing tests**

`app/tests/test_watchlists.py`:
```python
from helpers import label, seed_page
from torsearch.watchlists import Watchlist, evaluate, load_watchlists, match_local

A = label(1)


def test_match_local_keyword_and_regex():
    wls = [
        Watchlist(1, "acme", "keyword", "ACME Corp"),
        Watchlist(2, "cards", "regex", r"\b4[0-9]{15}\b"),
        Watchlist(3, "broken", "regex", "([bad"),
        Watchlist(4, "fts", "fts", "ignored locally"),
    ]
    assert match_local(wls, "leak of acme corp data, card 4111111111111111") == [1, 2]
    assert match_local(wls, "nothing") == []


async def test_evaluate_creates_alerts_once_including_fts(db):
    _, _, sid = await seed_page(db, A, title="Leak", text="Database dumps of Acme Corporation employees")
    async with db.acquire() as c:
        await c.execute(
            "INSERT INTO watchlists(name, kind, pattern) VALUES "
            "('kw', 'keyword', 'acme'), ('fts', 'fts', 'employee dump'), "
            "('miss', 'fts', 'ransomware'), ('off', 'keyword', 'acme')"
        )
        await c.execute("UPDATE watchlists SET enabled = false WHERE name = 'off'")
        wls = await load_watchlists(c)
        assert {w.name for w in wls} == {"kw", "fts", "miss"}
        text = "Leak\nDatabase dumps of Acme Corporation employees"
        matched = await evaluate(c, sid, text, wls)
        again = await evaluate(c, sid, text, wls)
        names = [r["name"] for r in await c.fetch(
            "SELECT w.name FROM alerts a JOIN watchlists w ON w.id = a.watchlist_id ORDER BY w.name"
        )]
    assert matched == again and len(matched) == 2
    assert names == ["fts", "kw"]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_watchlists.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.watchlists'`.

- [ ] **Step 3: Implement watchlists.py**

`app/torsearch/watchlists.py`:
```python
import re
from dataclasses import dataclass

FTS_MAX_CHARS = 200_000


@dataclass(frozen=True)
class Watchlist:
    id: int
    name: str
    kind: str      # keyword | regex | fts
    pattern: str


def match_local(watchlists: list[Watchlist], text: str) -> list[int]:
    lowered = text.lower()
    ids = []
    for w in watchlists:
        if w.kind == "keyword" and w.pattern.lower() in lowered:
            ids.append(w.id)
        elif w.kind == "regex":
            try:
                if re.search(w.pattern, text, re.IGNORECASE):
                    ids.append(w.id)
            except re.error:
                continue
    return ids


async def evaluate(conn, snapshot_id: int, text: str, watchlists: list[Watchlist]) -> list[int]:
    ids = set(match_local(watchlists, text))
    fts = [w for w in watchlists if w.kind == "fts"]
    if fts:
        rows = await conn.fetch(
            f"""
            SELECT w.id FROM unnest($1::int[], $2::text[]) AS w(id, q)
            WHERE to_tsvector('english', left($3, {FTS_MAX_CHARS})) @@ websearch_to_tsquery('english', w.q)
            """,
            [w.id for w in fts], [w.pattern for w in fts], text,
        )
        ids |= {r["id"] for r in rows}
    if ids:
        await conn.executemany(
            "INSERT INTO alerts(watchlist_id, snapshot_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            [(i, snapshot_id) for i in sorted(ids)],
        )
    return sorted(ids)


async def load_watchlists(conn) -> list[Watchlist]:
    rows = await conn.fetch("SELECT id, name, kind, pattern FROM watchlists WHERE enabled ORDER BY id")
    return [Watchlist(r["id"], r["name"], r["kind"], r["pattern"]) for r in rows]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_watchlists.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/watchlists.py app/tests/test_watchlists.py
git commit -m "feat: keyword/regex/full-text watchlists producing alerts

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 11: Crawl pipeline — process one fetched page

**Files:**
- Create: `app/torsearch/crawler/pipeline.py`
- Test: `app/tests/test_pipeline.py`

**Interfaces:**
- Consumes: `parse_html`, `parse_text` (Task 3); `content_hash`, `simhash64` (Task 4); `extract_entities` (Task 5); `Blocklist` (Task 6); `FetchResult` (Task 8); store functions (Task 9); `Watchlist`, `evaluate` (Task 10); `extract_onions`, `label_of` (Task 2)
- Produces: `OnionCtx(id: int, label: str, is_hub: bool)`, `PageOutcome(internal_links: list[str], blocked: bool = False, changed: bool = False, snapshot_id: int | None = None, favicon_url: str | None = None)`, `async process_page(conn, onion: OnionCtx, url: str, depth: int, res: FetchResult, *, blocklist: Blocklist, watchlists: list[Watchlist], store_raw_html: bool, hub_threshold: int) -> PageOutcome`
- Behavior:
  - A content rule with action `block` → `block_onion(conn, onion.id, "rule:<id>")`, return `blocked=True`. Rules with action `flag` → snapshot `flags` contains `"rule:<id>"`.
  - Other onions found in links **and** in plain text are registered with source `crawl:<this label>` and ref_url = page URL.
  - Content hash = `content_hash(title + "\n" + text)`. If it equals the latest snapshot's hash, only `touch_page`; otherwise save a snapshot (raw HTML zstd-compressed if `store_raw_html`), replace links, save entities (excluding this onion's own address), evaluate watchlists.
  - At depth 0, update `onions.title`, `root_content_hash`, `root_simhash`, and set `is_hub = true` when the page references ≥ `hub_threshold` distinct other onions.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_pipeline.py`:
```python
import zstandard

from helpers import label, onion_id
from torsearch.blocklist import Blocklist, Rule
from torsearch.crawler.pipeline import OnionCtx, process_page
from torsearch.fetch import FetchResult
from torsearch.watchlists import Watchlist

A, B, C, D = label(1), label(2), label(3), label(4)
ROOT = f"http://{A}.onion/"

PAGE = f"""<html lang="en"><head><title>Acme Leaks</title>
<meta name="description" content="leak site"><link rel="icon" href="/i.ico"></head>
<body><p>Contact ops@leaks.example.com</p><p>Backup mirror: {C}.onion</p><p>Also {A}.onion</p>
<a href="/about">About</a><a href="http://{B}.onion/">Partner</a></body></html>"""


def result(body: str, url=ROOT, ctype="text/html") -> FetchResult:
    return FetchResult(
        url=url, final_url=url, status=200, headers={"content-type": ctype, "server": "nginx"},
        content_type=ctype, body=body.encode(),
    )


async def ctx(db) -> OnionCtx:
    return OnionCtx(id=await onion_id(db, A), label=A, is_hub=False)


async def run(db, onion, res, *, url=ROOT, depth=0, blocklist=None, watchlists=(), hub_threshold=20):
    async with db.acquire() as c:
        return await process_page(
            c, onion, url, depth, res, blocklist=blocklist or Blocklist(), watchlists=list(watchlists),
            store_raw_html=True, hub_threshold=hub_threshold,
        )


async def test_new_page_stores_snapshot_links_entities_and_discovers_onions(db):
    onion = await ctx(db)
    out = await run(db, onion, result(PAGE))
    assert out.changed and not out.blocked and out.snapshot_id
    assert out.internal_links == [f"http://{A}.onion/about"]
    assert out.favicon_url == f"http://{A}.onion/i.ico"
    async with db.acquire() as c:
        snap = await c.fetchrow("SELECT * FROM snapshots WHERE id = $1", out.snapshot_id)
        assert snap["title"] == "Acme Leaks" and snap["server"] == "nginx"
        assert snap["meta"]["description"] == "leak site"
        assert zstandard.ZstdDecompressor().decompress(snap["raw_html"]) == PAGE.encode()
        found = {r["address"] for r in await c.fetch(
            "SELECT o.address FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE s.source = $1",
            f"crawl:{A}",
        )}
        assert found == {B, C}
        assert await c.fetchval("SELECT count(*) FROM links") == 1
        ents = {(r["kind"], r["value"]) for r in await c.fetch("SELECT kind, value FROM entities")}
        assert ("email", "ops@leaks.example.com") in ents
        assert ("onion", C) in ents and ("onion", A) not in ents
        o = await c.fetchrow("SELECT title, root_content_hash, root_simhash, is_hub FROM onions WHERE id = $1", onion.id)
        assert o["title"] == "Acme Leaks" and o["root_content_hash"] and not o["is_hub"]


async def test_unchanged_content_does_not_create_new_snapshot(db):
    onion = await ctx(db)
    first = await run(db, onion, result(PAGE))
    second = await run(db, onion, result(PAGE))
    third = await run(db, onion, result(PAGE.replace("Acme", "Globex")))
    assert first.changed and not second.changed and third.changed
    assert second.internal_links == first.internal_links
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM snapshots") == 2


async def test_block_rule_blocks_onion_and_purges_pages(db):
    onion = await ctx(db)
    await run(db, onion, result("<title>ok</title>fine"), url=f"http://{A}.onion/other", depth=1)
    bl = Blocklist(rules=[Rule(7, "keyword", "leaks", "block")])
    out = await run(db, onion, result(PAGE), blocklist=bl)
    assert out.blocked and out.internal_links == []
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT blocked, block_reason FROM onions WHERE id = $1", onion.id)
        assert row["blocked"] and row["block_reason"] == "rule:7"
        assert await c.fetchval("SELECT count(*) FROM pages") == 0


async def test_flag_rule_is_recorded_on_snapshot(db):
    onion = await ctx(db)
    out = await run(db, onion, result(PAGE), blocklist=Blocklist(rules=[Rule(3, "keyword", "mirror", "flag")]))
    async with db.acquire() as c:
        assert await c.fetchval("SELECT flags FROM snapshots WHERE id = $1", out.snapshot_id) == ["rule:3"]


async def test_watchlist_hit_creates_alert(db):
    onion = await ctx(db)
    async with db.acquire() as c:
        wid = await c.fetchval("INSERT INTO watchlists(name, kind, pattern) VALUES ('a', 'keyword', 'acme') RETURNING id")
    out = await run(db, onion, result(PAGE), watchlists=[Watchlist(wid, "a", "keyword", "acme")])
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM alerts WHERE snapshot_id = $1", out.snapshot_id) == 1


async def test_hub_detection_uses_threshold(db):
    onion = await ctx(db)
    page = f"<a href='http://{B}.onion/'>b</a><a href='http://{C}.onion/'>c</a> {D}.onion"
    await run(db, onion, result(page), hub_threshold=3)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT is_hub FROM onions WHERE id = $1", onion.id)


async def test_plain_text_page_is_indexed(db):
    onion = await ctx(db)
    out = await run(db, onion, result(f"paste with {B}.onion inside", ctype="text/plain"))
    assert out.changed
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_pipeline.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.crawler.pipeline'`.

- [ ] **Step 3: Implement pipeline.py**

`app/torsearch/crawler/pipeline.py`:
```python
from dataclasses import dataclass, field

import zstandard

from torsearch.blocklist import Blocklist
from torsearch.entities import extract_entities
from torsearch.fetch import FetchResult
from torsearch.hashing import content_hash, simhash64
from torsearch.onion import extract_onions, label_of
from torsearch.parse import parse_html, parse_text
from torsearch.store import (
    block_onion, onion_ids, register_onions, replace_links, save_entities, save_snapshot,
    touch_page, upsert_page,
)
from torsearch.watchlists import Watchlist, evaluate

_ZSTD = zstandard.ZstdCompressor(level=10)


@dataclass
class OnionCtx:
    id: int
    label: str
    is_hub: bool


@dataclass
class PageOutcome:
    internal_links: list[str] = field(default_factory=list)
    blocked: bool = False
    changed: bool = False
    snapshot_id: int | None = None
    favicon_url: str | None = None


async def process_page(
    conn, onion: OnionCtx, url: str, depth: int, res: FetchResult, *,
    blocklist: Blocklist, watchlists: list[Watchlist], store_raw_html: bool, hub_threshold: int,
) -> PageOutcome:
    body = res.text()
    parsed = parse_text(body) if res.content_type == "text/plain" else parse_html(body, res.final_url)

    hits = blocklist.check_content(parsed.title, parsed.text)
    block = next((h for h in hits if h.action == "block"), None)
    if block is not None:
        await block_onion(conn, onion.id, f"rule:{block.rule_id}")
        return PageOutcome(blocked=True)
    flags = [f"rule:{h.rule_id}" for h in hits]

    internal = [u for u, _ in parsed.links if label_of(u) == onion.label]
    external = [(u, a) for u, a in parsed.links if label_of(u) != onion.label]
    other_labels = ({label_of(u) for u, _ in external} | extract_onions(parsed.text)) - {onion.label, None}

    chash = content_hash(parsed.title + "\n" + parsed.text)
    shash = simhash64(parsed.text)
    outcome = PageOutcome(internal_links=internal, favicon_url=parsed.favicon_url if depth == 0 else None)

    async with conn.transaction():
        await register_onions(conn, [(lbl, f"crawl:{onion.label}", url) for lbl in other_labels], blocklist)
        page_id, latest_hash = await upsert_page(conn, onion.id, url, depth)
        if chash == latest_hash:
            await touch_page(conn, page_id)
        else:
            sid = await save_snapshot(
                conn, page_id, status=res.status, headers=res.headers, parsed=parsed,
                raw_html=_ZSTD.compress(res.body) if store_raw_html else None,
                content_hash=chash, simhash=shash, flags=flags,
            )
            await replace_links(conn, page_id, external, await onion_ids(conn, other_labels))
            entities = {e for e in extract_entities(parsed.text) if e != ("onion", onion.label)}
            await save_entities(conn, onion.id, page_id, entities)
            await evaluate(conn, sid, parsed.title + "\n" + parsed.text, watchlists)
            outcome.changed = True
            outcome.snapshot_id = sid
        if depth == 0:
            await conn.execute(
                "UPDATE onions SET title = $2, root_content_hash = $3, root_simhash = $4, "
                "is_hub = is_hub OR $5 WHERE id = $1",
                onion.id, parsed.title or None, chash, shash, len(other_labels) >= hub_threshold,
            )
    return outcome
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_pipeline.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/torsearch/crawler/pipeline.py app/tests/test_pipeline.py
git commit -m "feat: crawl pipeline (parse, filter, snapshot, links, entities, alerts)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 12: Crawler frontier, BFS worker, service helpers

**Files:**
- Create: `app/torsearch/crawler/frontier.py`, `app/torsearch/crawler/worker.py`, `app/torsearch/service.py`
- Test: `app/tests/test_crawler.py`

**Interfaces:**
- Consumes: `OnionCtx`, `process_page` (Task 11); `Fetcher` (Task 8); `register_onions` (Task 9); `favicon_hash` (Task 4); `root_url`, `label_of` (Task 2); `TTLCache` (Task 6); `load_blocklist` (Task 6); `load_watchlists` (Task 10); `Settings`, `create_pool` (Task 1)
- Produces (frontier.py): `LEASE`, `RECRAWL = 7 days`, `HUB_RECRAWL = 1 day`, `RETRY_UNREACHABLE = 6 hours`, `async claim_onion(conn, lease=LEASE) -> OnionCtx | None`, `async finish_onion(conn, onion_id: int, *, reachable: bool) -> None`
- Produces (worker.py): `SKIP_SUFFIXES`, `crawlable(url) -> bool`, `async crawl_onion(pool, fetcher, onion, *, settings, blocklist, watchlists) -> bool` (True if the root answered with any HTTP status), `async worker_loop(pool, fetcher, settings, bl_cache, wl_cache, stop)`, `async main()`
- Produces (service.py, reused by monitor and seeder): `install_stop_handlers(stop: asyncio.Event)`, `async sleep_or_stop(stop, seconds: float)`, `blocklist_cache(pool, ttl=300) -> TTLCache`, `watchlist_cache(pool, ttl=60) -> TTLCache`, `build_fetcher(settings, *, timeout: float | None = None, max_bytes: int | None = None) -> Fetcher`
- Claim order: hubs first, then highest reliability, then oldest `next_crawl_at`. Skips blocked, dead, not-yet-due and leased onions (`FOR UPDATE SKIP LOCKED`).
- `finish_onion` on success sets `status='up'`, clears `down_since`, sets `last_crawled`/`last_seen_up`, and reschedules (1 day for hubs, 7 days otherwise). On failure it only reschedules +6h. It never sets down/dead.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_crawler.py`:
```python
from datetime import timedelta

import httpx

from helpers import label, make_fetcher, onion_id
from torsearch.blocklist import Blocklist
from torsearch.config import Settings
from torsearch.crawler.frontier import claim_onion, finish_onion
from torsearch.crawler.pipeline import OnionCtx
from torsearch.crawler.worker import crawl_onion, crawlable

A, B, C = label(1), label(2), label(3)
BASE = f"http://{A}.onion"
SETTINGS = Settings(max_pages_per_onion=10, max_depth=3, politeness_delay=0, store_raw_html=True, hub_threshold=20)


def site(pages: dict[str, httpx.Response], requested: list[str]):
    def handler(req: httpx.Request) -> httpx.Response:
        requested.append(req.url.path)
        return pages.get(req.url.path, httpx.Response(404, headers={"content-type": "text/html"}, content=b"nf"))
    return handler


def html(body: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, content=body.encode())


async def crawl(db, handler, settings=SETTINGS, max_bytes=10_000):
    onion = OnionCtx(await onion_id(db, A), A, False)
    reachable = await crawl_onion(
        db, make_fetcher(handler, max_bytes=max_bytes), onion,
        settings=settings, blocklist=Blocklist(), watchlists=[],
    )
    return onion, reachable


async def page_urls(db) -> set[str]:
    async with db.acquire() as c:
        return {r["url"] for r in await c.fetch("SELECT url FROM pages")}


def test_crawlable_skips_binary_suffixes():
    assert crawlable(f"{BASE}/a/b.html") and crawlable(f"{BASE}/")
    assert not crawlable(f"{BASE}/x.JPG") and not crawlable(f"{BASE}/f.zip")


async def test_crawl_onion_stores_pages_discovers_onions_and_hashes_favicon(db):
    requested: list[str] = []
    pages = {
        "/": html(f"<title>Root</title><a href='/about'>a</a><a href='/img.png'>i</a>"
                  f"<a href='http://{B}.onion/'>b</a>"),
        "/about": html("<title>About</title> about us"),
        "/favicon.ico": httpx.Response(200, headers={"content-type": "image/x-icon"}, content=b"\x00\x00\x01"),
    }
    onion, reachable = await crawl(db, site(pages, requested))
    assert reachable
    assert "/img.png" not in requested
    assert await page_urls(db) == {f"{BASE}/", f"{BASE}/about"}
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM onions WHERE address = $1", B) == 1
        assert await c.fetchval("SELECT favicon_hash FROM onions WHERE id = $1", onion.id) is not None


async def test_url_variants_collapse_to_one_page(db):
    pages = {
        "/": html(f"<a href='/about'>1</a><a href='/about#x'>2</a><a href='http://WWW.{A.upper()}.onion:80/about'>3</a>"),
        "/about": html("about"),
    }
    requested: list[str] = []
    await crawl(db, site(pages, requested))
    assert requested.count("/about") == 1
    assert await page_urls(db) == {f"{BASE}/", f"{BASE}/about"}


async def test_oversized_page_is_not_stored(db):
    pages = {"/": html("<title>big</title>" + "x" * 5000)}
    _, reachable = await crawl(db, site(pages, []), max_bytes=1000)
    assert reachable
    assert await page_urls(db) == set()


async def test_max_pages_limit_is_respected(db):
    links = "".join(f"<a href='/p{i}'>p</a>" for i in range(30))
    pages = {"/": html(links), **{f"/p{i}": html(f"page {i}") for i in range(30)}}
    requested: list[str] = []
    settings = SETTINGS.model_copy(update={"max_pages_per_onion": 5})
    await crawl(db, site(pages, requested), settings=settings)
    assert len([p for p in requested if p != "/favicon.ico"]) == 5


async def test_cross_onion_root_redirect_registers_target(db):
    pages = {"/": httpx.Response(302, headers={"location": f"http://{C}.onion/"})}
    _, reachable = await crawl(db, site(pages, []))
    assert reachable
    async with db.acquire() as c:
        assert await c.fetchval(
            "SELECT source FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE o.address = $1", C
        ) == f"redirect:{A}"


async def test_unreachable_root_reschedules_and_releases_lock(db):
    def handler(req):
        raise httpx.ConnectTimeout("down")
    await onion_id(db, A)
    async with db.acquire() as c:
        onion = await claim_onion(c)
    reachable = await crawl_onion(
        db, make_fetcher(handler), onion, settings=SETTINGS, blocklist=Blocklist(), watchlists=[]
    )
    assert reachable is False
    async with db.acquire() as c:
        await finish_onion(c, onion.id, reachable=False)
        row = await c.fetchrow(
            "SELECT status, locked_until, next_crawl_at - now() AS wait FROM onions WHERE id = $1", onion.id
        )
    assert row["status"] == "unknown" and row["locked_until"] is None
    assert timedelta(hours=5) < row["wait"] <= timedelta(hours=6)


async def test_claim_order_and_exclusions(db):
    ids = {n: await onion_id(db, label(n)) for n in (1, 2, 3, 4, 5, 6)}
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET is_hub = true WHERE id = $1", ids[2])
        await c.execute("UPDATE onions SET reliability = 0.9 WHERE id = $1", ids[3])
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", ids[4])
        await c.execute("UPDATE onions SET status = 'dead' WHERE id = $1", ids[5])
        await c.execute("UPDATE onions SET next_crawl_at = now() + interval '1 day' WHERE id = $1", ids[6])
        claimed = [await claim_onion(c) for _ in range(4)]
    assert [o.id if o else None for o in claimed] == [ids[2], ids[3], ids[1], None]


async def test_finish_success_marks_up_and_uses_hub_interval(db):
    oid = await onion_id(db, A)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET is_hub = true, status = 'down', down_since = now() WHERE id = $1", oid)
        await finish_onion(c, oid, reachable=True)
        row = await c.fetchrow(
            "SELECT status, down_since, last_crawled, next_crawl_at - now() AS wait FROM onions WHERE id = $1", oid
        )
    assert row["status"] == "up" and row["down_since"] is None and row["last_crawled"] is not None
    assert timedelta(hours=23) < row["wait"] <= timedelta(days=1)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_crawler.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.crawler.frontier'`.

- [ ] **Step 3: Implement frontier.py**

`app/torsearch/crawler/frontier.py`:
```python
from datetime import timedelta

from torsearch.crawler.pipeline import OnionCtx

LEASE = timedelta(minutes=30)
RECRAWL = timedelta(days=7)
HUB_RECRAWL = timedelta(days=1)
RETRY_UNREACHABLE = timedelta(hours=6)

_CLAIM = """
UPDATE onions SET locked_until = now() + $1::interval
WHERE id = (
  SELECT id FROM onions
  WHERE NOT blocked AND status <> 'dead' AND next_crawl_at <= now()
    AND (locked_until IS NULL OR locked_until < now())
  ORDER BY is_hub DESC, reliability DESC, next_crawl_at
  LIMIT 1 FOR UPDATE SKIP LOCKED
)
RETURNING id, address, is_hub
"""

_FINISH = """
UPDATE onions SET
  locked_until = NULL,
  next_crawl_at = now() + CASE WHEN NOT $2::bool THEN $5::interval
                               WHEN is_hub THEN $4::interval ELSE $3::interval END,
  last_crawled = CASE WHEN $2::bool THEN now() ELSE last_crawled END,
  last_seen_up = CASE WHEN $2::bool THEN now() ELSE last_seen_up END,
  status = CASE WHEN $2::bool THEN 'up' ELSE status END,
  down_since = CASE WHEN $2::bool THEN NULL ELSE down_since END
WHERE id = $1
"""


async def claim_onion(conn, lease: timedelta = LEASE) -> OnionCtx | None:
    row = await conn.fetchrow(_CLAIM, lease)
    return OnionCtx(row["id"], row["address"], row["is_hub"]) if row else None


async def finish_onion(conn, onion_id: int, *, reachable: bool) -> None:
    await conn.execute(_FINISH, onion_id, reachable, RECRAWL, HUB_RECRAWL, RETRY_UNREACHABLE)
```

- [ ] **Step 4: Implement service.py**

`app/torsearch/service.py`:
```python
"""Plumbing shared by the long-running services (crawler, monitor, seeder)."""
import asyncio
import signal

from torsearch.blocklist import load_blocklist
from torsearch.cache import TTLCache
from torsearch.config import Settings
from torsearch.fetch import Fetcher
from torsearch.tor_pool import TorPool
from torsearch.watchlists import load_watchlists


def install_stop_handlers(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)


async def sleep_or_stop(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        pass


def blocklist_cache(pool, ttl: float = 300) -> TTLCache:
    async def load():
        async with pool.acquire() as conn:
            return await load_blocklist(conn)
    return TTLCache(load, ttl=ttl)


def watchlist_cache(pool, ttl: float = 60) -> TTLCache:
    async def load():
        async with pool.acquire() as conn:
            return await load_watchlists(conn)
    return TTLCache(load, ttl=ttl)


def build_fetcher(settings: Settings, *, timeout: float | None = None, max_bytes: int | None = None) -> Fetcher:
    return Fetcher(
        TorPool.from_setting(settings.tor_instances),
        timeout=timeout or settings.fetch_timeout,
        max_bytes=max_bytes or settings.max_page_bytes,
        user_agent=settings.user_agent,
    )
```

- [ ] **Step 5: Implement worker.py**

`app/torsearch/crawler/worker.py`:
```python
import asyncio
import logging
from collections import deque
from urllib.parse import urlsplit

from torsearch.config import Settings, get_settings
from torsearch.crawler.frontier import claim_onion, finish_onion
from torsearch.crawler.pipeline import OnionCtx, process_page
from torsearch.db import create_pool
from torsearch.fetch import Fetcher, FetchSession
from torsearch.hashing import favicon_hash
from torsearch.onion import label_of, root_url
from torsearch.service import (
    blocklist_cache, build_fetcher, install_stop_handlers, sleep_or_stop, watchlist_cache,
)
from torsearch.store import register_onions

log = logging.getLogger(__name__)

SKIP_SUFFIXES = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".css", ".js", ".json",
    ".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".pdf", ".doc", ".docx", ".xls",
    ".xlsx", ".mp4", ".mp3", ".avi", ".mkv", ".mov", ".webm", ".wav", ".exe", ".msi", ".apk",
    ".iso", ".bin", ".dmg", ".woff", ".woff2", ".ttf", ".eot",
)


def crawlable(url: str) -> bool:
    return not urlsplit(url).path.lower().endswith(SKIP_SUFFIXES)


async def crawl_onion(pool, fetcher: Fetcher, onion: OnionCtx, *, settings: Settings, blocklist, watchlists) -> bool:
    root = root_url(onion.label)
    queue: deque[tuple[str, int]] = deque([(root, 0)])
    seen = {root}
    fetched = 0
    favicon_url = None
    async with fetcher.session(onion.label) as session:
        while queue and fetched < settings.max_pages_per_onion:
            url, depth = queue.popleft()
            res = await session.get(url)
            fetched += 1
            if depth == 0 and not res.reachable:
                return False
            if res.redirect_to:
                target = label_of(res.redirect_to)
                if target and target != onion.label:
                    async with pool.acquire() as conn:
                        await register_onions(conn, [(target, f"redirect:{onion.label}", url)], blocklist)
                continue
            if res.error or res.status is None or not 200 <= res.status < 300:
                continue
            try:
                async with pool.acquire() as conn:
                    out = await process_page(
                        conn, onion, url, depth, res, blocklist=blocklist, watchlists=watchlists,
                        store_raw_html=settings.store_raw_html, hub_threshold=settings.hub_threshold,
                    )
            except Exception:
                log.exception("failed to process %s", url)
                continue
            if out.blocked:
                return True
            if depth == 0:
                favicon_url = out.favicon_url
            if depth < settings.max_depth:
                for link in out.internal_links:
                    if link not in seen and crawlable(link) and len(seen) < settings.max_pages_per_onion * 4:
                        seen.add(link)
                        queue.append((link, depth + 1))
            if queue and settings.politeness_delay:
                await asyncio.sleep(settings.politeness_delay)
        await _store_favicon(pool, session, onion, favicon_url or root + "favicon.ico")
    return True


async def _store_favicon(pool, session: FetchSession, onion: OnionCtx, icon_url: str) -> None:
    if label_of(icon_url) != onion.label:
        return
    res = await session.get(icon_url, allow_types=None, max_bytes=200_000)
    if res.error or res.status != 200 or not res.body or res.content_type.startswith("text/"):
        return
    async with pool.acquire() as conn:
        await conn.execute("UPDATE onions SET favicon_hash = $2 WHERE id = $1", onion.id, favicon_hash(res.body))


async def worker_loop(pool, fetcher: Fetcher, settings: Settings, bl_cache, wl_cache, stop: asyncio.Event) -> None:
    while not stop.is_set():
        async with pool.acquire() as conn:
            onion = await claim_onion(conn)
        if onion is None:
            await sleep_or_stop(stop, 10)
            continue
        reachable = False
        try:
            reachable = await crawl_onion(
                pool, fetcher, onion, settings=settings,
                blocklist=await bl_cache.get(), watchlists=await wl_cache.get(),
            )
        except Exception:
            log.exception("crawl of %s failed", onion.label)
        finally:
            async with pool.acquire() as conn:
                await finish_onion(conn, onion.id, reachable=reachable)
        log.info("crawled %s reachable=%s", onion.label, reachable)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=settings.crawler_concurrency + 5)
    fetcher = build_fetcher(settings)
    bl_cache, wl_cache = blocklist_cache(pool), watchlist_cache(pool)
    stop = asyncio.Event()
    install_stop_handlers(stop)
    log.info("crawler starting with %d workers", settings.crawler_concurrency)
    await asyncio.gather(*(
        worker_loop(pool, fetcher, settings, bl_cache, wl_cache, stop)
        for _ in range(settings.crawler_concurrency)
    ))
    await pool.close()
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_crawler.py -v`
Expected: all pass.

- [ ] **Step 7: Run the full suite**

Run: `docker compose --profile test run --rm test -q`
Expected: all tests pass.

- [ ] **Step 8: Commit**

```bash
git add app/torsearch/crawler/frontier.py app/torsearch/crawler/worker.py app/torsearch/service.py app/tests/test_crawler.py
git commit -m "feat: crawler frontier, BFS worker and shared service plumbing

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 13: Uptime monitor — prober, recording, rollups, service loop

**Files:**
- Create: `app/torsearch/monitor/prober.py`, `app/torsearch/monitor/rollup.py`, `app/torsearch/monitor/main.py`
- Test: `app/tests/test_monitor.py`

**Interfaces:**
- Consumes: `next_probe_delay`, `next_status` (Task 7); `reliability` (Task 7); `Fetcher` (Task 8); `root_url` (Task 2); service helpers (Task 12)
- Produces (prober.py): `ProbeOutcome(ok: bool, status_code: int | None, latency_ms: int, error: str | None, socks_error: int | None, tor_instance: str)`, `async probe_onion(fetcher, label, *, max_bytes=65536) -> ProbeOutcome` (any HTTP status counts as up; on failure it retries once on a **different** Tor instance), `async claim_due(conn, limit: int) -> list[tuple[int, str]]` (leases rows 15 min), `async record_probe(conn, onion_id, outcome, now: datetime | None = None) -> str | None` (returns the new status)
- Produces (rollup.py): `async rollup_uptime(conn, days: int = 2) -> None`, `async refresh_source_counts(conn) -> None`, `async recompute_reliability(conn) -> int`, `async prune_probes(conn, retention_days: int) -> int`
- Produces (main.py): `async probe_loop(pool, fetcher, concurrency, stop)`, `async maintenance_loop(pool, settings, stop)`, `async main()`

- [ ] **Step 1: Write the failing tests**

`app/tests/test_monitor.py`:
```python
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
```

Note: the rollup test uses probes a few minutes old. If it runs within 4 minutes of UTC midnight, the probes split across two days; the query sums "day >= current_date - 1", so the assertion still holds.

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_monitor.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.monitor.prober'`.

- [ ] **Step 3: Implement prober.py**

`app/torsearch/monitor/prober.py`:
```python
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
```

- [ ] **Step 4: Implement rollup.py**

`app/torsearch/monitor/rollup.py`:
```python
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
```

- [ ] **Step 5: Implement monitor/main.py**

`app/torsearch/monitor/main.py`:
```python
import asyncio
import logging

from torsearch.config import Settings, get_settings
from torsearch.db import create_pool
from torsearch.fetch import Fetcher
from torsearch.monitor.prober import claim_due, probe_onion, record_probe
from torsearch.monitor.rollup import prune_probes, recompute_reliability, rollup_uptime
from torsearch.service import build_fetcher, install_stop_handlers, sleep_or_stop

log = logging.getLogger(__name__)
MAINTENANCE_INTERVAL = 3600


async def probe_loop(pool, fetcher: Fetcher, concurrency: int, stop: asyncio.Event) -> None:
    sem = asyncio.Semaphore(concurrency)

    async def one(onion_id: int, label: str) -> None:
        async with sem:
            try:
                outcome = await probe_onion(fetcher, label)
                async with pool.acquire() as conn:
                    await record_probe(conn, onion_id, outcome)
            except Exception:
                log.exception("probe of %s failed", label)

    while not stop.is_set():
        async with pool.acquire() as conn:
            due = await claim_due(conn, concurrency * 4)
        if not due:
            await sleep_or_stop(stop, 15)
            continue
        await asyncio.gather(*(one(oid, label) for oid, label in due))
        log.info("probed %d onions", len(due))


async def maintenance_loop(pool, settings: Settings, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            async with pool.acquire() as conn:
                await rollup_uptime(conn)
                scored = await recompute_reliability(conn)
                pruned = await prune_probes(conn, settings.probe_retention_days)
            log.info("maintenance: rescored %d onions, pruned %d probes", scored, pruned)
        except Exception:
            log.exception("maintenance failed")
        await sleep_or_stop(stop, MAINTENANCE_INTERVAL)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=min(settings.probe_concurrency, 50) + 5)
    fetcher = build_fetcher(settings, timeout=settings.probe_timeout, max_bytes=65536)
    stop = asyncio.Event()
    install_stop_handlers(stop)
    log.info("monitor starting (concurrency %d)", settings.probe_concurrency)
    await asyncio.gather(
        probe_loop(pool, fetcher, settings.probe_concurrency, stop),
        maintenance_loop(pool, settings, stop),
    )
    await pool.close()
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_monitor.py -v`
Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add app/torsearch/monitor app/tests/test_monitor.py
git commit -m "feat: uptime monitor with retry-on-other-circuit, rollups and reliability

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---
### Task 14: Seeder sources — URL lists, GitHub repos, onion search engines, manual files

**Files:**
- Create: `app/torsearch/seeder/base.py`, `app/torsearch/seeder/sources.py`, `app/torsearch/seeder/catalog.py`
- Test: `app/tests/test_seed_sources.py`

**Interfaces:**
- Consumes: `Fetcher`, `FetchResult` (Task 8); `extract_onions`, `label_of`, `is_valid_v3` (Task 2); `parse_entry` (Task 6); `Settings`, `split_csv` (Task 1)
- Produces (base.py): `Candidate(label: str, source: str, ref: str | None = None)`, `SeedContext(fetcher: Fetcher, settings: Settings)`, `Source` Protocol (`name: str`, `interval: timedelta`, `async harvest(ctx) -> list[Candidate]`), `SourceError`, `candidates_from_text(text, source, ref=None, exclude=frozenset()) -> list[Candidate]`, `async fetch_url(ctx, url, *, max_bytes=20_000_000) -> FetchResult` (any content type, follows cross-host redirects), `require_ok(res) -> FetchResult` (raises `SourceError` on error or status ≥ 400)
- Produces (sources.py): `UrlSource(name, url, interval=1 day)`, `GithubRepoSource(name, repo, interval=1 day)` (downloads `https://api.github.com/repos/<repo>/tarball` and scans text files ≤ 5 MB), `SearchEngineSource(name, template, keywords, interval=1 day)` (`.name` is `search:<name>`; `{q}` in the template is replaced by the URL-encoded keyword; the engine's own onion is excluded; raises `SourceError` if every query fails), `ManualFilesSource(directory, interval=10 min)` (scans `*.txt`; accepts bare labels per line as well as onion URLs in free text)
- Produces (catalog.py): `URL_SOURCES`, `GITHUB_REPOS`, `SEARCH_ENGINES`, `default_sources(settings) -> list[Source]` (Task 15 appends the Onion-Location source)

- [ ] **Step 1: Write the failing tests**

`app/tests/test_seed_sources.py`:
```python
import io
import tarfile
from urllib.parse import urlsplit

import httpx
import pytest

from helpers import label, make_fetcher
from torsearch.config import Settings
from torsearch.onion import is_valid_v3, label_of
from torsearch.seeder.base import SeedContext, SourceError
from torsearch.seeder.catalog import SEARCH_ENGINES, default_sources
from torsearch.seeder.sources import GithubRepoSource, ManualFilesSource, SearchEngineSource, UrlSource

A, B, C = label(1), label(2), label(3)


def ctx(handler) -> SeedContext:
    return SeedContext(fetcher=make_fetcher(handler, max_bytes=50_000_000), settings=Settings())


async def test_url_source_extracts_onions_from_any_text():
    def handler(req):
        return httpx.Response(200, headers={"content-type": "application/json"},
                              content=f'{{"sites": ["http://{A}.onion", "{B}.onion/x"]}}'.encode())
    got = await UrlSource("list", "https://example.org/list.json").harvest(ctx(handler))
    assert [(c.label, c.source, c.ref) for c in got] == sorted(
        [(A, "list", "https://example.org/list.json"), (B, "list", "https://example.org/list.json")]
    )


async def test_url_source_raises_on_http_error():
    with pytest.raises(SourceError):
        await UrlSource("list", "https://example.org/x").harvest(ctx(lambda req: httpx.Response(503)))


async def test_github_repo_source_scans_text_files_in_tarball():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (
            ("repo-abc/README.md", f"see {A}.onion"),
            ("repo-abc/data/list.yaml", f"url: http://{B}.onion"),
            ("repo-abc/logo.png", f"{C}.onion"),  # not a text suffix: ignored
        ):
            raw = data.encode()
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))

    def handler(req):
        assert req.url.host == "api.github.com" and req.url.path == "/repos/owner/repo/tarball"
        return httpx.Response(200, headers={"content-type": "application/x-gzip"}, content=buf.getvalue())

    got = await GithubRepoSource("repo", "owner/repo").harvest(ctx(handler))
    assert {c.label for c in got} == {A, B}
    assert all(c.source == "repo" and c.ref.startswith("https://github.com/owner/repo/") for c in got)


async def test_search_engine_source_queries_each_keyword_and_excludes_itself():
    queries = []

    def handler(req):
        queries.append(req.url.params["q"])
        return httpx.Response(200, headers={"content-type": "text/html"},
                              content=f"<a href='http://{A}.onion/'>self</a> {B}.onion {C}.onion".encode())

    src = SearchEngineSource("eng", f"http://{A}.onion/search?q={{q}}", ["red team", "leaks"])
    got = await src.harvest(ctx(handler))
    assert src.name == "search:eng"
    assert queries == ["red team", "leaks"]
    assert {c.label for c in got} == {B, C}
    assert all(c.source == "search:eng" for c in got)


async def test_search_engine_source_raises_when_every_query_fails():
    def handler(req):
        raise httpx.ConnectTimeout("down")
    with pytest.raises(SourceError):
        await SearchEngineSource("eng", f"http://{A}.onion/?q={{q}}", ["x"]).harvest(ctx(handler))


async def test_manual_files_source_reads_bare_labels_and_free_text(tmp_path):
    (tmp_path / "a.txt").write_text(f"# comment\n{A}\nhttp://{B}.onion/page\n")
    (tmp_path / "b.txt").write_text(f"random text mentioning {C}.onion here")
    (tmp_path / "ignored.csv").write_text(f"{label(9)}")
    got = await ManualFilesSource(str(tmp_path)).harvest(ctx(lambda req: httpx.Response(500)))
    assert {c.label for c in got} == {A, B, C}
    assert await ManualFilesSource(str(tmp_path / "missing")).harvest(ctx(lambda r: httpx.Response(500))) == []


def test_catalog_search_engines_use_valid_v3_onions():
    # If this fails for an engine, remove that entry from SEARCH_ENGINES; do not guess an address.
    for name, template in SEARCH_ENGINES:
        assert label_of(template.format(q="x")) is not None, name


def test_default_sources_have_unique_names_and_include_extra_urls():
    settings = Settings(seed_urls="https://example.org/a.txt, https://example.org/b.txt", seed_keywords="x")
    names = [s.name for s in default_sources(settings)]
    assert len(names) == len(set(names))
    assert "url:example.org/a.txt" in names and "url:example.org/b.txt" in names
    assert "manual-files" in names and "real-world-onion-sites" in names
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_seed_sources.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.seeder.base'`.

- [ ] **Step 3: Implement base.py**

`app/torsearch/seeder/base.py`:
```python
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from torsearch.config import Settings
from torsearch.fetch import Fetcher, FetchResult
from torsearch.onion import extract_onions


@dataclass(frozen=True)
class Candidate:
    label: str
    source: str
    ref: str | None = None


@dataclass
class SeedContext:
    fetcher: Fetcher
    settings: Settings


class Source(Protocol):
    name: str
    interval: timedelta

    async def harvest(self, ctx: SeedContext) -> list[Candidate]: ...


class SourceError(RuntimeError):
    pass


def candidates_from_text(
    text: str, source: str, ref: str | None = None, exclude: frozenset[str] = frozenset()
) -> list[Candidate]:
    return [Candidate(lbl, source, ref) for lbl in sorted(extract_onions(text) - set(exclude))]


async def fetch_url(ctx: SeedContext, url: str, *, max_bytes: int = 20_000_000) -> FetchResult:
    async with ctx.fetcher.session(f"seed:{url}") as session:
        return await session.get(url, allow_types=None, max_bytes=max_bytes, same_host_only=False)


def require_ok(res: FetchResult) -> FetchResult:
    if res.error or res.status is None or res.status >= 400:
        raise SourceError(f"{res.url}: {res.error or res.status}")
    return res
```

- [ ] **Step 4: Implement sources.py**

`app/torsearch/seeder/sources.py`:
```python
import io
import tarfile
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote_plus

from torsearch.blocklist import parse_entry
from torsearch.onion import extract_onions, label_of
from torsearch.seeder.base import (
    Candidate, SeedContext, SourceError, candidates_from_text, fetch_url, require_ok,
)

DAY = timedelta(days=1)


class UrlSource:
    def __init__(self, name: str, url: str, interval: timedelta = DAY):
        self.name, self.url, self.interval = name, url, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        res = require_ok(await fetch_url(ctx, self.url))
        return candidates_from_text(res.text(), self.name, self.url)


class GithubRepoSource:
    TEXT_SUFFIXES = (".md", ".txt", ".yaml", ".yml", ".json", ".csv", ".html", ".rst", ".toml")
    MAX_FILE_BYTES = 5_000_000

    def __init__(self, name: str, repo: str, interval: timedelta = DAY):
        self.name, self.repo, self.interval = name, repo, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        url = f"https://api.github.com/repos/{self.repo}/tarball"
        res = require_ok(await fetch_url(ctx, url, max_bytes=100_000_000))
        found: dict[str, str] = {}
        with tarfile.open(fileobj=io.BytesIO(res.body), mode="r:*") as tar:
            for member in tar:
                if (not member.isfile() or member.size > self.MAX_FILE_BYTES
                        or not member.name.lower().endswith(self.TEXT_SUFFIXES)):
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                text = handle.read().decode("utf-8", "replace")
                path = member.name.split("/", 1)[-1]
                for lbl in extract_onions(text):
                    found.setdefault(lbl, f"https://github.com/{self.repo}/blob/HEAD/{path}")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


class SearchEngineSource:
    def __init__(self, name: str, template: str, keywords: list[str], interval: timedelta = DAY):
        self.name = f"search:{name}"
        self.template, self.keywords, self.interval = template, keywords, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        own = label_of(self.template.format(q="x"))
        found: dict[str, str] = {}
        failures = 0
        async with ctx.fetcher.session(f"seed:{self.name}") as session:
            for keyword in self.keywords:
                url = self.template.format(q=quote_plus(keyword))
                res = await session.get(url, allow_types=None, max_bytes=5_000_000, same_host_only=False)
                if res.error or res.status is None or res.status >= 400:
                    failures += 1
                    continue
                for lbl in extract_onions(res.text()) - {own}:
                    found.setdefault(lbl, url)
        if self.keywords and failures == len(self.keywords):
            raise SourceError(f"{self.name}: all {failures} queries failed")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


class ManualFilesSource:
    name = "manual-files"

    def __init__(self, directory: str, interval: timedelta = timedelta(minutes=10)):
        self.directory, self.interval = directory, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        root = Path(self.directory)
        if not root.is_dir():
            return []
        found: dict[str, str] = {}
        for path in sorted(root.glob("*.txt")):
            text = path.read_text("utf-8", errors="replace")
            labels = extract_onions(text)
            for line in text.splitlines():
                entry = parse_entry(line)
                if entry and entry[1] == "addr":
                    labels.add(entry[0])
            for lbl in labels:
                found.setdefault(lbl, f"file:{path.name}")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]
```

- [ ] **Step 5: Implement catalog.py**

`app/torsearch/seeder/catalog.py`:
```python
"""Built-in discovery sources. Every fetch goes through Tor (clearnet via exits)."""
from urllib.parse import urlsplit

from torsearch.config import Settings, split_csv
from torsearch.seeder.sources import GithubRepoSource, ManualFilesSource, SearchEngineSource, UrlSource

# Plain pages/APIs whose text contains onion addresses.
URL_SOURCES = (
    ("real-world-onion-sites", "https://raw.githubusercontent.com/alecmuffett/real-world-onion-sites/master/README.md"),
    ("torproject-onions", "https://onion.torproject.org/"),
    ("securedrop-directory", "https://securedrop.org/api/v1/directory/"),
    ("ahmia-onions", "https://ahmia.fi/onions/"),
    ("ransomware.live", "https://api.ransomware.live/v2/groups"),
    ("ransomwatch", "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json"),
)

# Whole repositories scanned for onion addresses (threat-intel curated lists).
GITHUB_REPOS = (
    ("oniontree", "onionltd/oniontree"),
    ("deepdarkcti", "fastfire/deepdarkCTI"),
)

# Onion search engines queried with SEED_KEYWORDS; result pages are harvested for addresses.
SEARCH_ENGINES = (
    ("ahmia", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={q}"),
    ("torch", "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega?P={q}"),
    ("haystak", "http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion/?q={q}"),
)


def default_sources(settings: Settings) -> list:
    keywords = split_csv(settings.seed_keywords)
    sources: list = [UrlSource(name, url) for name, url in URL_SOURCES]
    sources += [GithubRepoSource(name, repo) for name, repo in GITHUB_REPOS]
    sources += [SearchEngineSource(name, template, keywords) for name, template in SEARCH_ENGINES]
    for url in split_csv(settings.seed_urls):
        parts = urlsplit(url)
        sources.append(UrlSource(f"url:{parts.hostname}{parts.path}", url))
    sources.append(ManualFilesSource(settings.seeds_dir))
    return sources
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_seed_sources.py -v`
Expected: all pass. If `test_catalog_search_engines_use_valid_v3_onions` fails for an engine, delete that entry from `SEARCH_ENGINES` (or replace it with an address you have verified) and re-run.

- [ ] **Step 7: Commit**

```bash
git add app/torsearch/seeder/base.py app/torsearch/seeder/sources.py app/torsearch/seeder/catalog.py app/tests/test_seed_sources.py
git commit -m "feat: discovery sources (lists, GitHub repos, onion search engines, manual files)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 15: Onion-Location harvesting from the Tranco top list

**Files:**
- Create: `app/torsearch/seeder/onion_location.py`
- Modify: `app/torsearch/seeder/catalog.py` (append the source in `default_sources`)
- Test: `app/tests/test_onion_location.py`

**Interfaces:**
- Consumes: `SeedContext`, `Candidate`, `fetch_url`, `require_ok` (Task 14); `FetchResult` (Task 8); `extract_onions`, `label_of` (Task 2)
- Produces: `parse_tranco_zip(data: bytes, top_n: int) -> list[str]`, `onions_from_response(res: FetchResult) -> set[str]` (reads the `Onion-Location` header, the `Alt-Svc` header and `<meta http-equiv="onion-location">`), `OnionLocationSource(top_n: int, concurrency: int = 32, circuits: int = 8)` with `name = "onion-location"` and `interval = 7 days`
- Per-domain requests use one of `circuits` isolation keys, which avoids building 20k separate Tor circuits.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_onion_location.py`:
```python
import io
import zipfile

import httpx

from helpers import label, make_fetcher
from torsearch.config import Settings
from torsearch.fetch import FetchResult
from torsearch.seeder.base import SeedContext
from torsearch.seeder.catalog import default_sources
from torsearch.seeder.onion_location import OnionLocationSource, onions_from_response, parse_tranco_zip

A, B, C = label(1), label(2), label(3)


def tranco_zip(domains: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "".join(f"{i},{d}\n" for i, d in enumerate(domains, 1)))
    return buf.getvalue()


def test_parse_tranco_zip_takes_top_n():
    assert parse_tranco_zip(tranco_zip(["a.com", "b.org", "c.net"]), 2) == ["a.com", "b.org"]


def test_onions_from_response_reads_header_alt_svc_and_meta():
    res = FetchResult(
        url="https://x/", final_url="https://x/", status=200, content_type="text/html",
        headers={
            "onion-location": f"http://{A}.onion/path",
            "alt-svc": f'h2="{B}.onion:443"; ma=86400',
            "content-type": "text/html",
        },
        body=f'<meta http-equiv="Onion-Location" content="http://{C}.onion/">'.encode(),
    )
    assert onions_from_response(res) == {A, B, C}
    assert onions_from_response(FetchResult(url="u", final_url="u")) == set()


async def test_harvest_checks_each_domain():
    def handler(req):
        host = req.url.host
        if host == "tranco-list.eu":
            return httpx.Response(200, headers={"content-type": "application/zip"},
                                  content=tranco_zip(["example.com", "test.org", "nothing.net", "extra.io"]))
        if host == "example.com":
            return httpx.Response(200, headers={"onion-location": f"http://{A}.onion/", "content-type": "text/html"})
        if host == "test.org":
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  content=f'<meta http-equiv="onion-location" content="http://{B}.onion/">'.encode())
        if host == "extra.io":
            raise AssertionError("beyond top_n")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<p>nothing</p>")

    ctx = SeedContext(fetcher=make_fetcher(handler, max_bytes=50_000_000), settings=Settings())
    got = await OnionLocationSource(top_n=3).harvest(ctx)
    assert {(c.label, c.ref) for c in got} == {(A, "https://example.com/"), (B, "https://test.org/")}
    assert all(c.source == "onion-location" for c in got)


def test_default_sources_include_onion_location():
    assert "onion-location" in [s.name for s in default_sources(Settings())]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_onion_location.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.seeder.onion_location'`.

- [ ] **Step 3: Implement onion_location.py**

`app/torsearch/seeder/onion_location.py`:
```python
"""Find onions that clearnet sites advertise via Onion-Location / Alt-Svc / meta tags."""
import asyncio
import csv
import io
import re
import zipfile
from datetime import timedelta

from torsearch.fetch import FetchResult
from torsearch.onion import extract_onions, label_of
from torsearch.seeder.base import Candidate, SeedContext, fetch_url, require_ok

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
_META = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?onion-location[^>]*>", re.IGNORECASE)


def parse_tranco_zip(data: bytes, top_n: int) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        with z.open(name) as f:
            reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
            domains = []
            for row in reader:
                if len(row) >= 2:
                    domains.append(row[1].strip())
                if len(domains) >= top_n:
                    break
    return domains


def onions_from_response(res: FetchResult) -> set[str]:
    found: set[str] = set()
    location = res.headers.get("onion-location")
    if location and (lbl := label_of(location.strip())):
        found.add(lbl)
    found |= extract_onions(res.headers.get("alt-svc", ""))
    if res.body and "html" in res.content_type:
        for tag in _META.findall(res.text()):
            found |= extract_onions(tag)
    return found


class OnionLocationSource:
    name = "onion-location"
    interval = timedelta(days=7)

    def __init__(self, top_n: int, concurrency: int = 32, circuits: int = 8):
        self.top_n, self.concurrency, self.circuits = top_n, concurrency, circuits

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        tranco = require_ok(await fetch_url(ctx, TRANCO_URL, max_bytes=50_000_000))
        domains = parse_tranco_zip(tranco.body, self.top_n)
        sem = asyncio.Semaphore(self.concurrency)
        found: dict[str, str] = {}

        async def check(i: int, domain: str) -> None:
            url = f"https://{domain}/"
            async with sem:
                async with ctx.fetcher.session(f"seed:onion-location:{i % self.circuits}") as session:
                    res = await session.get(
                        url, allow_types=None, max_bytes=65536, same_host_only=False, max_redirects=3
                    )
            for lbl in onions_from_response(res):
                found.setdefault(lbl, url)

        await asyncio.gather(*(check(i, d) for i, d in enumerate(domains)))
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]
```

- [ ] **Step 4: Register the source in catalog.py**

In `app/torsearch/seeder/catalog.py`, add the import and append the source before the `return`:
```python
from torsearch.seeder.onion_location import OnionLocationSource
```
```python
    sources.append(OnionLocationSource(settings.tranco_top_n))
    return sources
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_onion_location.py tests/test_seed_sources.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/torsearch/seeder/onion_location.py app/torsearch/seeder/catalog.py app/tests/test_onion_location.py
git commit -m "feat: harvest Onion-Location/Alt-Svc onions from Tranco top sites

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 16: Blocklist loading + seeder service

**Files:**
- Create: `app/torsearch/seeder/blocklists.py`, `app/torsearch/seeder/runner.py`
- Test: `app/tests/test_seeder.py`

**Interfaces:**
- Consumes: `parse_entry`, `load_blocklist`, `Blocklist` (Task 6); `apply_address_blocklist`, `register_onions` (Task 9); `refresh_source_counts` (Task 13); `SeedContext`, `Source`, `SourceError` (Task 14); `default_sources` (Tasks 14–15); service helpers (Task 12)
- Produces (blocklists.py): `async read_location(fetcher, location: str) -> str` (URL via Tor, otherwise a file path), `async load_blocklist_source(conn, location: str, text: str) -> int` (replaces that source's entries; returns the entry count), `async refresh_blocklists(pool, fetcher, configured: list[str]) -> Blocklist` (loads configured + DB-registered sources, then applies the address blocklist to stored onions)
- Produces (runner.py): `BLOCKLIST_JOB = "blocklists"`, `async run_source(pool, source, ctx, blocklist) -> int` (new onions; records `seed_runs`), `async due_sources(conn, sources) -> list`, `class Seeder(pool, ctx, sources, bl_cache)` with `async cycle() -> list[asyncio.Task]` (refreshes blocklists daily; starts each due source as a background task unless it is already running), `async main()`
- The admin UI (Task 20) forces work by deleting `seed_runs` rows: deleting `blocklists` reloads blocklists within 60 s, and deleting all rows re-runs every source.

- [ ] **Step 1: Write the failing tests**

`app/tests/test_seeder.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_seeder.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.seeder.blocklists'`.

- [ ] **Step 3: Implement blocklists.py**

`app/torsearch/seeder/blocklists.py`:
```python
import logging
from pathlib import Path

from torsearch.blocklist import Blocklist, load_blocklist, parse_entry
from torsearch.seeder.base import SourceError
from torsearch.store import apply_address_blocklist

log = logging.getLogger(__name__)


async def read_location(fetcher, location: str) -> str:
    if location.startswith(("http://", "https://")):
        async with fetcher.session("seed:blocklists") as session:
            res = await session.get(location, allow_types=None, max_bytes=50_000_000, same_host_only=False)
        if res.error or res.status is None or res.status >= 400:
            raise SourceError(f"{location}: {res.error or res.status}")
        return res.text()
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
```

- [ ] **Step 4: Implement runner.py**

`app/torsearch/seeder/runner.py`:
```python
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_seeder.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/torsearch/seeder/blocklists.py app/torsearch/seeder/runner.py app/tests/test_seeder.py
git commit -m "feat: seeder service with blocklist loading and background source runs

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---
### Task 17: Web app skeleton, home + search

**Files:**
- Create: `app/torsearch/web/app.py`, `app/torsearch/web/deps.py`, `app/torsearch/web/queries.py`, `app/torsearch/web/routes/search.py`
- Create: `app/torsearch/web/templates/base.html`, `app/torsearch/web/templates/index.html`, `app/torsearch/web/templates/search.html`, `app/torsearch/web/static/style.css`
- Modify: `app/tests/conftest.py` (add the `client` fixture)
- Test: `app/tests/test_web_search.py`

**Interfaces:**
- Consumes: `create_pool` (Task 1), `ENTITY_KINDS` (Task 5), `TOR_SOCKS_ERRORS` (Task 8)
- Produces (app.py): `create_app(pool=None) -> FastAPI`. When `pool` is given (tests), it is used as-is; otherwise the lifespan creates one from settings. Later tasks add routers to the `ROUTERS` tuple.
- Produces (deps.py): `TEMPLATES` (Jinja2Templates with filters `ago`, `dt`, `socks`), `get_conn(request)` dependency, `async render(request, conn, name, *, status_code=200, **ctx)` (adds `unseen_alerts`)
- Produces (queries.py): `PAGE_SIZE = 20`, `render_snippet(raw) -> Markup`, `async search(conn, q, *, online_only=False, lang=None, entity_kind=None, limit=PAGE_SIZE, offset=0) -> tuple[list[dict], bool]` (each dict has `page_id, url, title, address, status, reliability, last_seen_up, score, snippet_html`; bool = has next page), `async count_hits(conn, q, *, online_only=False, lang=None, entity_kind=None) -> int` (capped at 1000), `async stats(conn) -> dict`, `async seed_runs(conn) -> list`
- Routes: `GET /` (search box, index stats, discovery source table), `GET /search?q=&online=1&lang=&entity=&page=`
- Snippets are built with `[[[`/`]]]` sentinels, HTML-escaped in Python, and only then turned into `<mark>`. Everything else relies on Jinja autoescaping. Raw HTML is never rendered.

- [ ] **Step 1: Add the client fixture**

Append to `app/tests/conftest.py`:
```python
import httpx


@pytest.fixture
async def client(db):
    from torsearch.web.app import create_app

    app = create_app(pool=db)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c
```

- [ ] **Step 2: Write the failing tests**

`app/tests/test_web_search.py`:
```python
import pytest

from helpers import label, seed_page

A, B = label(1), label(2)


async def test_home_shows_stats_and_sources(db, client):
    await seed_page(db, A)
    async with db.acquire() as c:
        await c.execute("INSERT INTO seed_runs(source, last_run, found, error) VALUES ('src-x', now(), 5, 'oops')")
    r = await client.get("/")
    assert r.status_code == 200
    assert "Onions" in r.text and "src-x" in r.text and "oops" in r.text


async def test_search_finds_page_and_highlights_terms(db, client):
    await seed_page(db, A, title="Carding Forum", text="fresh dumps daily with escrow")
    await seed_page(db, B, title="Cooking", text="recipes only")
    r = await client.get("/search", params={"q": "dumps"})
    assert r.status_code == 200
    assert A in r.text and B not in r.text
    assert "<mark>dumps</mark>" in r.text
    assert "1 results" in r.text


async def test_search_escapes_html_in_snippets_and_titles(db, client):
    await seed_page(db, A, title="<script>alert(1)</script>", text="evil <img src=x onerror=alert(2)> payload")
    r = await client.get("/search", params={"q": "payload"})
    assert r.status_code == 200
    assert "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text
    assert "<img src=x" not in r.text and "&lt;img src=x" in r.text


@pytest.mark.parametrize("q", ['"a" OR -b &&', "the", "!!!", "a" * 600, "x\x00y", "((", "tsquery:*"])
async def test_search_tolerates_weird_queries(db, client, q):
    await seed_page(db, A, text="something")
    r = await client.get("/search", params={"q": q, "entity": "bogus", "lang": "zz"})
    assert r.status_code == 200


async def test_empty_query_redirects_home(client):
    r = await client.get("/search", params={"q": "   "})
    assert r.status_code == 303 and r.headers["location"] == "/"


async def test_search_filters_online_and_entity(db, client):
    oid, _, _ = await seed_page(db, A, text="shared term alpha")
    await seed_page(db, B, text="shared term beta ops@x.example.com")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET status = 'up' WHERE id = $1", oid)
        bid = await c.fetchval("SELECT id FROM onions WHERE address = $1", B)
        pid = await c.fetchval("SELECT id FROM pages WHERE onion_id = $1", bid)
        eid = await c.fetchval("INSERT INTO entities(kind, value) VALUES ('email', 'ops@x.example.com') RETURNING id")
        await c.execute("INSERT INTO entity_sightings(entity_id, onion_id, page_id) VALUES ($1, $2, $3)", eid, bid, pid)
    online = await client.get("/search", params={"q": "shared", "online": "1"})
    assert A in online.text and B not in online.text
    with_email = await client.get("/search", params={"q": "shared", "entity": "email"})
    assert B in with_email.text and A not in with_email.text


async def test_blocked_onions_are_hidden_from_search(db, client):
    oid, _, _ = await seed_page(db, A, text="hidden gem")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", oid)
    r = await client.get("/search", params={"q": "gem"})
    assert A not in r.text


async def test_static_css_is_served(client):
    r = await client.get("/static/style.css")
    assert r.status_code == 200 and "--bg" in r.text
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_web_search.py -v`
Expected: FAIL, `ModuleNotFoundError: No module named 'torsearch.web.app'`.

- [ ] **Step 4: Implement deps.py**

`app/torsearch/web/deps.py`:
```python
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from torsearch.fetch import TOR_SOCKS_ERRORS

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = int((datetime.now(timezone.utc) - dt).total_seconds())
    if seconds < 0:
        return "in the future"
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit} ago"
    return f"{seconds}s ago"


def dt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M") if value else "—"


def socks(code: int | None) -> str:
    return "" if code is None else TOR_SOCKS_ERRORS.get(code, hex(code))


TEMPLATES.env.filters.update(ago=ago, dt=dt, socks=socks)


async def get_conn(request: Request):
    async with request.app.state.pool.acquire() as conn:
        yield conn


async def render(request: Request, conn, name: str, *, status_code: int = 200, **ctx):
    ctx["unseen_alerts"] = await conn.fetchval("SELECT count(*) FROM alerts WHERE NOT seen")
    return TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)
```

- [ ] **Step 5: Implement queries.py (search section)**

`app/torsearch/web/queries.py`:
```python
"""Read-side SQL for the web UI."""
import html

from markupsafe import Markup

PAGE_SIZE = 20
_HL_START, _HL_STOP = "[[[", "]]]"

_FILTERS = """
  p.tsv @@ q.query AND NOT o.blocked
  AND ($2::bool IS NOT TRUE OR o.status = 'up')
  AND ($3::text IS NULL OR s.lang LIKE $3 || '%')
  AND ($4::text IS NULL OR EXISTS (
        SELECT 1 FROM entity_sightings es JOIN entities e ON e.id = es.entity_id
        WHERE es.page_id = p.id AND e.kind = $4))
"""

_SEARCH = f"""
WITH q AS (SELECT websearch_to_tsquery('english', $1) AS query),
hits AS (
  SELECT p.id,
         ts_rank_cd(p.tsv, q.query) * (0.5 + o.reliability)
           * CASE WHEN o.status = 'up' THEN 1.2 ELSE 1 END AS score
  FROM pages p
  JOIN onions o ON o.id = p.onion_id
  JOIN snapshots s ON s.id = p.latest_snapshot_id
  CROSS JOIN q
  WHERE {_FILTERS}
  ORDER BY score DESC, p.id
  LIMIT $5 OFFSET $6
)
SELECT p.id AS page_id, p.url, p.title, o.address, o.status, o.reliability, o.last_seen_up, h.score,
       ts_headline('english', left(s.body_text, 50000), q.query,
                   'StartSel="[[[", StopSel="]]]", MaxFragments=2, MaxWords=30, MinWords=12') AS snippet
FROM hits h
JOIN pages p ON p.id = h.id
JOIN onions o ON o.id = p.onion_id
JOIN snapshots s ON s.id = p.latest_snapshot_id
CROSS JOIN q
ORDER BY h.score DESC, p.id
"""

_COUNT = f"""
WITH q AS (SELECT websearch_to_tsquery('english', $1) AS query)
SELECT count(*) FROM (
  SELECT 1 FROM pages p
  JOIN onions o ON o.id = p.onion_id
  JOIN snapshots s ON s.id = p.latest_snapshot_id
  CROSS JOIN q
  WHERE {_FILTERS}
  LIMIT 1000
) t
"""


def render_snippet(raw: str | None) -> Markup:
    escaped = html.escape(raw or "")
    return Markup(escaped.replace(_HL_START, "<mark>").replace(_HL_STOP, "</mark>"))


async def search(conn, q: str, *, online_only=False, lang=None, entity_kind=None, limit=PAGE_SIZE, offset=0):
    rows = await conn.fetch(_SEARCH, q, online_only, lang, entity_kind, limit + 1, offset)
    results = [dict(r) | {"snippet_html": render_snippet(r["snippet"])} for r in rows[:limit]]
    return results, len(rows) > limit


async def count_hits(conn, q: str, *, online_only=False, lang=None, entity_kind=None) -> int:
    return await conn.fetchval(_COUNT, q, online_only, lang, entity_kind)


async def stats(conn) -> dict:
    row = await conn.fetchrow(
        """
        SELECT
          (SELECT count(*) FROM onions WHERE NOT blocked) AS onions,
          (SELECT count(*) FROM onions WHERE NOT blocked AND status = 'up') AS up,
          (SELECT count(*) FROM onions WHERE NOT blocked AND status = 'down') AS down,
          (SELECT count(*) FROM onions WHERE NOT blocked AND status = 'dead') AS dead,
          (SELECT count(*) FROM onions WHERE blocked) AS blocked,
          (SELECT count(*) FROM pages) AS pages,
          (SELECT count(*) FROM snapshots) AS snapshots,
          (SELECT count(*) FROM entities) AS entities,
          (SELECT count(*) FROM onions WHERE first_seen > now() - interval '24 hours') AS new_24h,
          (SELECT count(*) FROM probes WHERE ts > now() - interval '24 hours') AS probes_24h
        """
    )
    return dict(row)


async def seed_runs(conn):
    return await conn.fetch("SELECT source, last_run, found, error FROM seed_runs ORDER BY source")
```

- [ ] **Step 6: Implement routes/search.py and app.py**

`app/torsearch/web/routes/search.py`:
```python
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.entities import ENTITY_KINDS
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def home(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "index.html", stats=await queries.stats(conn), sources=await queries.seed_runs(conn))


@router.get("/search", response_class=HTMLResponse)
async def search_page(
    request: Request, q: str = "", online: bool = False, lang: str = "", entity: str = "", page: int = 1,
    conn=Depends(get_conn),
):
    q = q.replace("\x00", "").strip()[:500]
    if not q:
        return RedirectResponse("/", status_code=303)
    page = max(1, min(page, 50))
    kind = entity if entity in ENTITY_KINDS else None
    lang_filter = "".join(ch for ch in lang.lower() if ch.isalpha() or ch == "-")[:8] or None
    filters = {"online_only": online, "lang": lang_filter, "entity_kind": kind}
    results, has_next = await queries.search(conn, q, offset=(page - 1) * queries.PAGE_SIZE, **filters)
    total = await queries.count_hits(conn, q, **filters)
    base = {k: v for k, v in {"q": q, "online": "1" if online else "", "lang": lang_filter or "", "entity": kind or ""}.items() if v}
    return await render(
        request, conn, "search.html",
        q=q, online=online, lang=lang_filter, entity=kind, entity_kinds=ENTITY_KINDS,
        results=results, page=page, has_next=has_next,
        total_label=f"{total}+" if total >= 1000 else str(total),
        prev_qs=urlencode({**base, "page": page - 1}), next_qs=urlencode({**base, "page": page + 1}),
    )
```

`app/torsearch/web/app.py`:
```python
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from torsearch.config import get_settings
from torsearch.db import create_pool
from torsearch.web.routes import search

ROUTERS = (search.router,)


def create_app(pool=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owned = None
        if app.state.pool is None:
            owned = app.state.pool = await create_pool(get_settings().database_url, max_size=10)
        yield
        if owned is not None:
            await owned.close()

    app = FastAPI(title="localscanner", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.pool = pool
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    for router in ROUTERS:
        app.include_router(router)
    return app
```

- [ ] **Step 7: Write templates and CSS**

`app/torsearch/web/templates/base.html`:
```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>{% block title %}localscanner{% endblock %}</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<header class="top">
  <a class="brand" href="/">localscanner</a>
  <nav>
    <a href="/">Search</a>
    <a href="/onions">Onions</a>
    <a href="/entities">Entities</a>
    <a href="/mirrors">Mirrors</a>
    <a href="/watchlists">Watchlists</a>
    <a href="/alerts">Alerts{% if unseen_alerts %} <span class="badge">{{ unseen_alerts }}</span>{% endif %}</a>
    <a href="/admin">Admin</a>
  </nav>
</header>
<main>
{% block content %}{% endblock %}
</main>
</body>
</html>
```

`app/torsearch/web/templates/index.html`:
```html
{% extends "base.html" %}
{% block content %}
<form class="search big" action="/search" method="get">
  <input name="q" placeholder="Search the onion index…" autofocus>
  <button>Search</button>
</form>
<section class="stats">
  {% for key, name in [("onions", "Onions"), ("up", "Online"), ("down", "Down"), ("dead", "Dead"),
                       ("blocked", "Blocked"), ("pages", "Pages"), ("snapshots", "Snapshots"),
                       ("entities", "Entities"), ("new_24h", "New onions (24h)"), ("probes_24h", "Probes (24h)")] %}
  <div class="stat"><div class="num">{{ stats[key] }}</div><div class="lbl">{{ name }}</div></div>
  {% endfor %}
</section>
<h2>Discovery sources</h2>
<table>
  <tr><th>Source</th><th>Last run</th><th>Candidates</th><th>Error</th></tr>
  {% for r in sources %}
  <tr><td>{{ r.source }}</td><td>{{ r.last_run|ago }}</td><td>{{ r.found }}</td><td class="err">{{ r.error or "" }}</td></tr>
  {% else %}
  <tr><td colspan="4" class="muted">The seeder has not run yet.</td></tr>
  {% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/search.html`:
```html
{% extends "base.html" %}
{% block title %}{{ q }} – localscanner{% endblock %}
{% block content %}
<form class="search" action="/search" method="get">
  <input name="q" value="{{ q }}">
  <label><input type="checkbox" name="online" value="1" {% if online %}checked{% endif %}> online only</label>
  <input name="lang" value="{{ lang or '' }}" placeholder="lang" size="4">
  <select name="entity">
    <option value="">any entity</option>
    {% for k in entity_kinds %}<option value="{{ k }}" {% if k == entity %}selected{% endif %}>has {{ k }}</option>{% endfor %}
  </select>
  <button>Search</button>
</form>
<p class="muted">{{ total_label }} results</p>
{% for r in results %}
<article class="hit">
  <a class="title" href="/onion/{{ r.address }}">{{ r.title or r.url }}</a>
  <div class="url">
    <span class="status {{ r.status }}">{{ r.status }}</span>
    <code>{{ r.url }}</code> · reliability {{ '%.2f'|format(r.reliability) }} ·
    <a href="/page/{{ r.page_id }}">history</a>
  </div>
  <p class="snippet">{{ r.snippet_html }}</p>
</article>
{% else %}
<p>No results.</p>
{% endfor %}
<nav class="pager">
  {% if page > 1 %}<a href="/search?{{ prev_qs }}">← previous</a>{% endif %}
  {% if has_next %}<a href="/search?{{ next_qs }}">next →</a>{% endif %}
</nav>
{% endblock %}
```

`app/torsearch/web/static/style.css`:
```css
:root {
  --bg: #0f1115; --fg: #e6e6e6; --muted: #8a8f98; --accent: #7aa2f7; --card: #171a21;
  --border: #262b36; --good: #3fb950; --mid: #d29922; --bad: #f85149; --none: #30363d;
}
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--fg); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header.top { display: flex; gap: 24px; align-items: center; padding: 12px 24px; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
.brand { font-weight: 700; color: var(--fg); }
nav a { margin-right: 16px; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 16px; }
form.search { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 16px; }
form.search input[name=q] { flex: 1; min-width: 240px; }
input, select, textarea, button { background: var(--card); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font: inherit; }
button { cursor: pointer; background: #1f2633; }
textarea { width: 100%; min-height: 120px; }
.big input[name=q] { font-size: 18px; padding: 12px; }
.muted { color: var(--muted); }
.stats { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 12px; margin: 24px 0; }
.stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
.stat .num { font-size: 22px; font-weight: 700; }
.stat .lbl { color: var(--muted); font-size: 13px; }
.hit { padding: 12px 0; border-bottom: 1px solid var(--border); }
.hit .title { font-size: 17px; }
code { color: var(--muted); font-size: 13px; word-break: break-all; }
mark { background: #5a4a00; color: inherit; }
.status { font-size: 12px; padding: 1px 6px; border-radius: 4px; background: var(--none); }
.status.up { background: #1b4d2b; }
.status.down { background: #5c4412; }
.status.dead { background: #5c1b1b; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 24px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 13px; }
.heatmap { display: grid; grid-template-columns: repeat(30, 14px); gap: 3px; margin: 8px 0 24px; }
.cell { width: 14px; height: 14px; border-radius: 2px; background: var(--none); }
.cell.good { background: var(--good); }
.cell.mid { background: var(--mid); }
.cell.bad { background: var(--bad); }
pre.body { white-space: pre-wrap; word-break: break-word; background: var(--card); padding: 12px; border-radius: 8px; border: 1px solid var(--border); }
.diff div { font-family: monospace; white-space: pre-wrap; }
.diff .add { background: #12361f; }
.diff .del { background: #3d1418; }
.diff .hunk { color: var(--accent); }
.badge { background: var(--bad); color: #fff; border-radius: 10px; padding: 0 7px; font-size: 12px; }
.err { color: var(--bad); font-size: 13px; }
.flash { background: var(--card); border: 1px solid var(--border); padding: 8px 12px; border-radius: 6px; margin-bottom: 16px; }
form.inline { display: inline; }
.pager a { margin-right: 16px; }
```

- [ ] **Step 8: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_web_search.py -v`
Expected: all pass.

- [ ] **Step 9: Commit**

```bash
git add app/torsearch/web app/tests/conftest.py app/tests/test_web_search.py
git commit -m "feat: web UI skeleton with full-text search and index stats

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 18: Web — onion detail, onion list, page history, snapshot view, diff

**Files:**
- Create: `app/torsearch/web/routes/onions.py`
- Create: `app/torsearch/web/templates/onion.html`, `onions.html`, `page.html`, `snapshot.html`, `diff.html`
- Modify: `app/torsearch/web/queries.py` (append), `app/torsearch/web/app.py` (add `onions.router` to `ROUTERS`)
- Test: `app/tests/test_web_onions.py`

**Interfaces:**
- Consumes: `NEAR_DUP_DISTANCE` (Task 4), `render`, `get_conn` (Task 17)
- Produces (queries.py): `ONION_SORTS`, `uptime_class(ratio) -> str` (none|good ≥ 0.95|mid ≥ 0.5|bad), `async list_onions(conn, status, sort, *, offset=0, limit=50) -> tuple[list, bool]`, `async onion_detail(conn, address) -> dict | None` (keys: `o, pages, sources, probes, heatmap, entities, inbound, outbound, mirrors, meta, headers`), `async find_mirrors(conn, onion) -> list`, `async page_history(conn, page_id) -> tuple[Record | None, list]`, `async get_snapshot(conn, snapshot_id) -> Record | None` (never selects `raw_html`), `diff_lines(a: str, b: str) -> list[tuple[str, str]]`
- Routes: `GET /onions?status=&sort=&page=`, `GET /onion/{address}` (404 if unknown or blocked; accepts a trailing `.onion`), `GET /page/{page_id}`, `GET /snapshot/{snapshot_id}`, `GET /diff?a=&b=` (404 unless both snapshots belong to the same page)

- [ ] **Step 1: Write the failing tests**

`app/tests/test_web_onions.py`:
```python
from helpers import label, seed_page
from torsearch.web.queries import diff_lines, uptime_class

A, B, C = label(1), label(2), label(3)


def test_uptime_class_thresholds():
    assert [uptime_class(x) for x in (None, 1.0, 0.95, 0.6, 0.1)] == ["none", "good", "good", "mid", "bad"]


def test_diff_lines_classifies_changes():
    lines = diff_lines("a\nb\nc", "a\nB\nc")
    assert ("del", "-b") in lines and ("add", "+B") in lines and lines[0][0] == "hunk"
    assert diff_lines("same", "same") == []


async def test_onion_detail_shows_metadata_uptime_and_mirrors(db, client):
    oid, _, _ = await seed_page(db, A, title="Leak Site", text="alpha", meta={"generator": "WordPress"})
    other, _, _ = await seed_page(db, B, title="Leak Site clone", text="alpha")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET root_content_hash = 'same', root_simhash = 12345 WHERE id = ANY($1::bigint[])", [oid, other])
        await c.execute("INSERT INTO probes(onion_id, ok, status_code, latency_ms, socks_error) VALUES ($1, false, NULL, 30000, 240)", oid)
        await c.execute("INSERT INTO uptime_daily(onion_id, day, checks, ok) VALUES ($1, current_date, 4, 4)", oid)
    r = await client.get(f"/onion/{A}.onion")
    assert r.status_code == 200
    body = r.text
    assert "Leak Site" in body and "WordPress" in body and "nginx" in body
    assert body.count('class="cell') == 90 and 'class="cell good"' in body
    assert "onion descriptor not found" in body
    assert B in body and "identical content" in body


async def test_unknown_or_blocked_onion_is_404(db, client):
    assert (await client.get(f"/onion/{C}")).status_code == 404
    assert (await client.get("/onion/not-an-onion")).status_code == 404
    oid, _, _ = await seed_page(db, A)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET blocked = true WHERE id = $1", oid)
    assert (await client.get(f"/onion/{A}")).status_code == 404


async def test_page_history_snapshot_and_diff(db, client):
    _, pid, s1 = await seed_page(db, A, title="v1", text="line one\n<b>bold</b>")
    _, _, s2 = await seed_page(db, A, title="v2", text="line one\nline two")
    _, _, other = await seed_page(db, B, text="x")
    history = await client.get(f"/page/{pid}")
    assert history.status_code == 200 and f"/diff?a={s1}&b={s2}" in history.text
    snap = await client.get(f"/snapshot/{s1}")
    assert snap.status_code == 200 and "&lt;b&gt;bold&lt;/b&gt;" in snap.text
    diff = await client.get("/diff", params={"a": s1, "b": s2})
    assert diff.status_code == 200 and "+line two" in diff.text
    assert (await client.get("/diff", params={"a": s1, "b": other})).status_code == 404
    assert (await client.get("/page/999999")).status_code == 404
    assert (await client.get("/snapshot/999999")).status_code == 404


async def test_onion_list_filters_by_status(db, client):
    oid, _, _ = await seed_page(db, A, title="Up One")
    await seed_page(db, B, title="Unknown One")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET status = 'up' WHERE id = $1", oid)
    r = await client.get("/onions", params={"status": "up", "sort": "bogus"})
    assert r.status_code == 200 and A in r.text and B not in r.text
    assert B in (await client.get("/onions")).text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_web_onions.py -v`
Expected: FAIL, `ImportError: cannot import name 'diff_lines' from 'torsearch.web.queries'`.

- [ ] **Step 3: Append the onion queries to queries.py**

Add at the top of `app/torsearch/web/queries.py`:
```python
import difflib
from datetime import timedelta

from torsearch.hashing import NEAR_DUP_DISTANCE
```

Append:
```python
ONION_SORTS = {
    "reliability": "reliability DESC",
    "first_seen": "first_seen DESC",
    "last_seen": "last_seen_up DESC NULLS LAST",
    "sources": "source_count DESC",
}


def uptime_class(ratio: float | None) -> str:
    if ratio is None:
        return "none"
    if ratio >= 0.95:
        return "good"
    if ratio >= 0.5:
        return "mid"
    return "bad"


async def list_onions(conn, status: str | None, sort: str, *, offset: int = 0, limit: int = 50):
    order = ONION_SORTS.get(sort, ONION_SORTS["reliability"])
    rows = await conn.fetch(
        f"""
        SELECT address, title, status, reliability, source_count, first_seen, last_seen_up, is_hub
        FROM onions WHERE NOT blocked AND ($1::text IS NULL OR status = $1)
        ORDER BY {order}, id LIMIT $2 OFFSET $3
        """,
        status, limit + 1, offset,
    )
    return rows[:limit], len(rows) > limit


async def find_mirrors(conn, onion) -> list:
    return await conn.fetch(
        """
        SELECT address, title, status,
               coalesce(root_content_hash = $2, false) AS same_content,
               coalesce(favicon_hash = $3, false) AS same_favicon,
               CASE WHEN $4::bigint IS NOT NULL AND $4::bigint <> 0 AND root_simhash IS NOT NULL AND root_simhash <> 0
                    THEN bit_count((root_simhash # $4::bigint)::bit(64)) END AS distance
        FROM onions
        WHERE id <> $1 AND NOT blocked AND (
              root_content_hash = $2 OR favicon_hash = $3
              OR ($4::bigint IS NOT NULL AND $4::bigint <> 0 AND root_simhash IS NOT NULL AND root_simhash <> 0
                  AND bit_count((root_simhash # $4::bigint)::bit(64)) <= $5))
        ORDER BY same_content DESC, distance NULLS LAST
        LIMIT 50
        """,
        onion["id"], onion["root_content_hash"], onion["favicon_hash"], onion["root_simhash"], NEAR_DUP_DISTANCE,
    )


async def onion_detail(conn, address: str) -> dict | None:
    o = await conn.fetchrow("SELECT * FROM onions WHERE address = $1", address)
    if o is None:
        return None
    oid = o["id"]
    daily = {
        r["day"]: r for r in await conn.fetch(
            "SELECT day, checks, ok FROM uptime_daily WHERE onion_id = $1 AND day > current_date - 90", oid
        )
    }
    today = await conn.fetchval("SELECT current_date")
    heatmap = []
    for back in range(89, -1, -1):
        day = today - timedelta(days=back)
        r = daily.get(day)
        ratio = r["ok"] / r["checks"] if r and r["checks"] else None
        heatmap.append({"day": day, "ratio": ratio, "cls": uptime_class(ratio)})
    root = await conn.fetchrow(
        "SELECT s.meta, s.headers FROM pages p JOIN snapshots s ON s.id = p.latest_snapshot_id "
        "WHERE p.onion_id = $1 ORDER BY p.depth, p.id LIMIT 1", oid,
    )
    return {
        "o": o,
        "heatmap": heatmap,
        "meta": root["meta"] if root else {},
        "headers": root["headers"] if root else {},
        "pages": await conn.fetch(
            "SELECT p.id, p.url, p.title, p.depth, p.last_crawled, "
            "(SELECT count(*) FROM snapshots s WHERE s.page_id = p.id) AS versions "
            "FROM pages p WHERE p.onion_id = $1 ORDER BY p.depth, p.url LIMIT 200", oid,
        ),
        "sources": await conn.fetch(
            "SELECT source, ref_url, first_seen FROM onion_sources WHERE onion_id = $1 ORDER BY first_seen LIMIT 100", oid
        ),
        "probes": await conn.fetch(
            "SELECT ts, ok, status_code, latency_ms, error, socks_error, tor_instance FROM probes "
            "WHERE onion_id = $1 ORDER BY ts DESC LIMIT 20", oid,
        ),
        "entities": await conn.fetch(
            """
            SELECT e.id, e.kind, e.value, count(DISTINCT es2.onion_id) AS onions
            FROM entity_sightings es
            JOIN entities e ON e.id = es.entity_id
            JOIN entity_sightings es2 ON es2.entity_id = e.id
            WHERE es.onion_id = $1 GROUP BY e.id ORDER BY e.kind, e.value LIMIT 500
            """, oid,
        ),
        "inbound": await conn.fetch(
            "SELECT DISTINCT o.address, o.title FROM links l JOIN pages p ON p.id = l.from_page_id "
            "JOIN onions o ON o.id = p.onion_id WHERE l.to_onion_id = $1 AND NOT o.blocked LIMIT 100", oid,
        ),
        "outbound": await conn.fetch(
            "SELECT o.address, o.title, o.status, count(*) AS n FROM links l JOIN pages p ON p.id = l.from_page_id "
            "JOIN onions o ON o.id = l.to_onion_id WHERE p.onion_id = $1 AND NOT o.blocked "
            "GROUP BY o.id ORDER BY n DESC LIMIT 100", oid,
        ),
        "mirrors": await find_mirrors(conn, o),
    }


async def page_history(conn, page_id: int):
    page = await conn.fetchrow(
        "SELECT p.id, p.url, p.title, o.address FROM pages p JOIN onions o ON o.id = p.onion_id "
        "WHERE p.id = $1 AND NOT o.blocked", page_id,
    )
    if page is None:
        return None, []
    snapshots = await conn.fetch(
        "SELECT id, fetched_at, status_code, title, length(body_text) AS size, flags FROM snapshots "
        "WHERE page_id = $1 ORDER BY fetched_at DESC, id DESC LIMIT 200", page_id,
    )
    return page, snapshots


async def get_snapshot(conn, snapshot_id: int):
    return await conn.fetchrow(
        """
        SELECT s.id, s.page_id, s.fetched_at, s.status_code, s.headers, s.meta, s.lang, s.server, s.title,
               s.body_text, s.content_hash, s.flags, p.url, o.address
        FROM snapshots s JOIN pages p ON p.id = s.page_id JOIN onions o ON o.id = p.onion_id
        WHERE s.id = $1 AND NOT o.blocked
        """,
        snapshot_id,
    )


def diff_lines(a: str, b: str) -> list[tuple[str, str]]:
    out = []
    for line in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=3):
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("@@"):
            cls = "hunk"
        elif line.startswith("+"):
            cls = "add"
        elif line.startswith("-"):
            cls = "del"
        else:
            cls = "ctx"
        out.append((cls, line))
    return out
```

- [ ] **Step 4: Implement routes/onions.py and register it**

`app/torsearch/web/routes/onions.py`:
```python
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()
STATUSES = ("up", "down", "dead", "unknown")


@router.get("/onions", response_class=HTMLResponse)
async def onions_page(request: Request, status: str = "", sort: str = "reliability", page: int = 1, conn=Depends(get_conn)):
    status_filter = status if status in STATUSES else None
    sort = sort if sort in queries.ONION_SORTS else "reliability"
    page = max(1, page)
    rows, has_next = await queries.list_onions(conn, status_filter, sort, offset=(page - 1) * 50)
    base = {k: v for k, v in {"status": status_filter or "", "sort": sort}.items() if v}
    return await render(
        request, conn, "onions.html", rows=rows, status=status_filter, sort=sort, statuses=STATUSES,
        sorts=list(queries.ONION_SORTS), page=page, has_next=has_next,
        prev_qs=urlencode({**base, "page": page - 1}), next_qs=urlencode({**base, "page": page + 1}),
    )


@router.get("/onion/{address}", response_class=HTMLResponse)
async def onion_page(request: Request, address: str, conn=Depends(get_conn)):
    detail = await queries.onion_detail(conn, address.lower().removesuffix(".onion"))
    if detail is None or detail["o"]["blocked"]:
        raise HTTPException(status_code=404)
    return await render(request, conn, "onion.html", **detail)


@router.get("/page/{page_id}", response_class=HTMLResponse)
async def page_page(request: Request, page_id: int, conn=Depends(get_conn)):
    page, snapshots = await queries.page_history(conn, page_id)
    if page is None:
        raise HTTPException(status_code=404)
    return await render(request, conn, "page.html", page=page, snapshots=snapshots)


@router.get("/snapshot/{snapshot_id}", response_class=HTMLResponse)
async def snapshot_page(request: Request, snapshot_id: int, conn=Depends(get_conn)):
    snap = await queries.get_snapshot(conn, snapshot_id)
    if snap is None:
        raise HTTPException(status_code=404)
    return await render(request, conn, "snapshot.html", s=snap)


@router.get("/diff", response_class=HTMLResponse)
async def diff_page(request: Request, a: int, b: int, conn=Depends(get_conn)):
    old, new = await queries.get_snapshot(conn, a), await queries.get_snapshot(conn, b)
    if old is None or new is None or old["page_id"] != new["page_id"]:
        raise HTTPException(status_code=404)
    return await render(
        request, conn, "diff.html", old=old, new=new,
        lines=queries.diff_lines(f"{old['title'] or ''}\n{old['body_text']}", f"{new['title'] or ''}\n{new['body_text']}"),
    )
```

In `app/torsearch/web/app.py`, change the import and tuple to:
```python
from torsearch.web.routes import onions, search

ROUTERS = (search.router, onions.router)
```

- [ ] **Step 5: Write the templates**

`app/torsearch/web/templates/onion.html`:
```html
{% extends "base.html" %}
{% block title %}{{ o.title or o.address }} – localscanner{% endblock %}
{% block content %}
<h1>{{ o.title or "(untitled)" }}</h1>
<p><code>{{ o.address }}.onion</code> <span class="status {{ o.status }}">{{ o.status }}</span>
  {% if o.is_hub %}<span class="status">hub</span>{% endif %}</p>
<table>
  <tr><th>Reliability</th><td>{{ '%.2f'|format(o.reliability) }}</td><th>Sources</th><td>{{ o.source_count }}</td></tr>
  <tr><th>First seen</th><td>{{ o.first_seen|dt }}</td><th>Last seen up</th><td>{{ o.last_seen_up|dt }}</td></tr>
  <tr><th>Last crawled</th><td>{{ o.last_crawled|dt }}</td><th>Next crawl</th><td>{{ o.next_crawl_at|dt }}</td></tr>
  <tr><th>Down since</th><td>{{ o.down_since|dt }}</td><th>Favicon hash</th><td>{{ o.favicon_hash if o.favicon_hash is not none else "—" }}</td></tr>
</table>
<form class="inline" method="post" action="/admin/recrawl/{{ o.address }}"><button>Recrawl now</button></form>
<form class="inline" method="post" action="/admin/block">
  <input type="hidden" name="entry" value="{{ o.address }}"><button>Block this onion</button>
</form>

<h2>Uptime (last 90 days)</h2>
<div class="heatmap">
  {% for c in heatmap %}<div class="cell {{ c.cls }}" title="{{ c.day }}: {{ '%.0f%%'|format(c.ratio * 100) if c.ratio is not none else 'no data' }}"></div>{% endfor %}
</div>
<table>
  <tr><th>Time</th><th>Result</th><th>HTTP</th><th>Latency</th><th>Error</th><th>Tor</th></tr>
  {% for p in probes %}
  <tr><td>{{ p.ts|dt }}</td><td>{{ "up" if p.ok else "down" }}</td><td>{{ p.status_code or "" }}</td>
      <td>{% if p.latency_ms is not none %}{{ p.latency_ms }} ms{% endif %}</td>
      <td>{{ p.error or "" }}{% if p.socks_error %} ({{ p.socks_error|socks }}){% endif %}</td><td>{{ p.tor_instance or "" }}</td></tr>
  {% else %}<tr><td colspan="6" class="muted">Not probed yet.</td></tr>{% endfor %}
</table>

<h2>Pages</h2>
<table>
  <tr><th>URL</th><th>Title</th><th>Depth</th><th>Versions</th><th>Crawled</th></tr>
  {% for p in pages %}
  <tr><td><a href="/page/{{ p.id }}"><code>{{ p.url }}</code></a></td><td>{{ p.title or "" }}</td><td>{{ p.depth }}</td>
      <td>{{ p.versions }}</td><td>{{ p.last_crawled|ago }}</td></tr>
  {% else %}<tr><td colspan="5" class="muted">Not crawled yet.</td></tr>{% endfor %}
</table>

<h2>Root page metadata</h2>
<table>{% for k, v in meta.items() %}<tr><th>{{ k }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
<h3>Response headers</h3>
<table>{% for k, v in headers.items() %}<tr><th>{{ k }}</th><td><code>{{ v }}</code></td></tr>{% endfor %}</table>

<h2>Entities</h2>
<table>
  <tr><th>Kind</th><th>Value</th><th>Seen on onions</th></tr>
  {% for e in entities %}<tr><td>{{ e.kind }}</td><td><a href="/entity/{{ e.id }}"><code>{{ e.value }}</code></a></td><td>{{ e.onions }}</td></tr>
  {% else %}<tr><td colspan="3" class="muted">None extracted.</td></tr>{% endfor %}
</table>

<h2>Likely mirrors / clones</h2>
<table>
  <tr><th>Onion</th><th>Title</th><th>Status</th><th>Match</th></tr>
  {% for m in mirrors %}
  <tr><td><a href="/onion/{{ m.address }}"><code>{{ m.address }}</code></a></td><td>{{ m.title or "" }}</td><td>{{ m.status }}</td>
      <td>{% if m.same_content %}identical content {% endif %}{% if m.same_favicon %}same favicon {% endif %}{% if m.distance is not none %}simhash Δ{{ m.distance }}{% endif %}</td></tr>
  {% else %}<tr><td colspan="4" class="muted">None found.</td></tr>{% endfor %}
</table>

<h2>Links out</h2>
<table>
  <tr><th>Onion</th><th>Title</th><th>Status</th><th>Links</th></tr>
  {% for l in outbound %}<tr><td><a href="/onion/{{ l.address }}"><code>{{ l.address }}</code></a></td><td>{{ l.title or "" }}</td><td>{{ l.status }}</td><td>{{ l.n }}</td></tr>{% endfor %}
</table>

<h2>Linked from</h2>
<table>
  <tr><th>Onion</th><th>Title</th></tr>
  {% for l in inbound %}<tr><td><a href="/onion/{{ l.address }}"><code>{{ l.address }}</code></a></td><td>{{ l.title or "" }}</td></tr>{% endfor %}
</table>

<h2>Discovery sources</h2>
<table>
  <tr><th>Source</th><th>Reference</th><th>First seen</th></tr>
  {% for s in sources %}<tr><td>{{ s.source }}</td><td><code>{{ s.ref_url or "" }}</code></td><td>{{ s.first_seen|dt }}</td></tr>{% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/onions.html`:
```html
{% extends "base.html" %}
{% block title %}Onions – localscanner{% endblock %}
{% block content %}
<form class="search" action="/onions" method="get">
  <select name="status"><option value="">any status</option>
    {% for s in statuses %}<option value="{{ s }}" {% if s == status %}selected{% endif %}>{{ s }}</option>{% endfor %}</select>
  <select name="sort">{% for s in sorts %}<option value="{{ s }}" {% if s == sort %}selected{% endif %}>sort by {{ s }}</option>{% endfor %}</select>
  <button>Filter</button>
</form>
<table>
  <tr><th>Onion</th><th>Title</th><th>Status</th><th>Reliability</th><th>Sources</th><th>First seen</th><th>Last up</th></tr>
  {% for o in rows %}
  <tr><td><a href="/onion/{{ o.address }}"><code>{{ o.address }}</code></a>{% if o.is_hub %} <span class="status">hub</span>{% endif %}</td>
      <td>{{ o.title or "" }}</td><td><span class="status {{ o.status }}">{{ o.status }}</span></td>
      <td>{{ '%.2f'|format(o.reliability) }}</td><td>{{ o.source_count }}</td><td>{{ o.first_seen|dt }}</td><td>{{ o.last_seen_up|ago }}</td></tr>
  {% else %}<tr><td colspan="7" class="muted">No onions.</td></tr>{% endfor %}
</table>
<nav class="pager">
  {% if page > 1 %}<a href="/onions?{{ prev_qs }}">← previous</a>{% endif %}
  {% if has_next %}<a href="/onions?{{ next_qs }}">next →</a>{% endif %}
</nav>
{% endblock %}
```

`app/torsearch/web/templates/page.html`:
```html
{% extends "base.html" %}
{% block title %}History – localscanner{% endblock %}
{% block content %}
<h1>Page history</h1>
<p><a href="/onion/{{ page.address }}"><code>{{ page.address }}</code></a> · <code>{{ page.url }}</code></p>
<table>
  <tr><th>Fetched</th><th>HTTP</th><th>Title</th><th>Size</th><th>Flags</th><th></th></tr>
  {% for s in snapshots %}
  <tr><td><a href="/snapshot/{{ s.id }}">{{ s.fetched_at|dt }}</a></td><td>{{ s.status_code or "" }}</td>
      <td>{{ s.title or "" }}</td><td>{{ s.size }} chars</td><td>{{ s.flags|join(", ") }}</td>
      <td>{% if not loop.last %}<a href="/diff?a={{ snapshots[loop.index0 + 1].id }}&b={{ s.id }}">diff vs previous</a>{% endif %}</td></tr>
  {% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/snapshot.html`:
```html
{% extends "base.html" %}
{% block title %}Snapshot – localscanner{% endblock %}
{% block content %}
<h1>{{ s.title or "(untitled)" }}</h1>
<p><a href="/onion/{{ s.address }}"><code>{{ s.address }}</code></a> · <a href="/page/{{ s.page_id }}"><code>{{ s.url }}</code></a></p>
<table>
  <tr><th>Fetched</th><td>{{ s.fetched_at|dt }}</td><th>HTTP</th><td>{{ s.status_code or "" }}</td></tr>
  <tr><th>Language</th><td>{{ s.lang or "" }}</td><th>Server</th><td>{{ s.server or "" }}</td></tr>
  <tr><th>Content hash</th><td colspan="3"><code>{{ s.content_hash }}</code></td></tr>
  <tr><th>Flags</th><td colspan="3">{{ s.flags|join(", ") }}</td></tr>
</table>
<h2>Metadata</h2>
<table>{% for k, v in s.meta.items() %}<tr><th>{{ k }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
<h2>Headers</h2>
<table>{% for k, v in s.headers.items() %}<tr><th>{{ k }}</th><td><code>{{ v }}</code></td></tr>{% endfor %}</table>
<h2>Text</h2>
<pre class="body">{{ s.body_text }}</pre>
{% endblock %}
```

`app/torsearch/web/templates/diff.html`:
```html
{% extends "base.html" %}
{% block title %}Diff – localscanner{% endblock %}
{% block content %}
<h1>Changes</h1>
<p><code>{{ new.url }}</code><br>
  <a href="/snapshot/{{ old.id }}">{{ old.fetched_at|dt }}</a> → <a href="/snapshot/{{ new.id }}">{{ new.fetched_at|dt }}</a></p>
<div class="diff">
  {% for cls, line in lines %}<div class="{{ cls }}">{{ line }}</div>{% else %}<p class="muted">No text differences.</p>{% endfor %}
</div>
{% endblock %}
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_web_onions.py tests/test_web_search.py -v`
Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add app/torsearch/web app/tests/test_web_onions.py
git commit -m "feat: onion detail with uptime heatmap, mirrors, history and diffs

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 19: Web — entities, watchlists, alerts, mirror clusters

**Files:**
- Create: `app/torsearch/web/routes/osint.py`
- Create: `app/torsearch/web/templates/entities.html`, `entity.html`, `watchlists.html`, `alerts.html`, `mirrors.html`
- Modify: `app/torsearch/web/queries.py` (append), `app/torsearch/web/app.py` (add `osint.router`)
- Test: `app/tests/test_web_osint.py`

**Interfaces:**
- Consumes: `ENTITY_KINDS` (Task 5), `content_hash` (Task 4), `render`, `get_conn` (Task 17)
- Produces (queries.py): `async list_entities(conn, kind, q, limit=200)`, `async entity_detail(conn, entity_id) -> tuple[Record | None, list]`, `async list_watchlists(conn)`, `validate_watchlist(name, kind, pattern) -> str | None`, `async create_watchlist(conn, name, kind, pattern) -> int`, `async backfill_watchlist(conn, watchlist_id) -> int` (alerts for existing latest snapshots; returns 0 if Postgres rejects the pattern), `async delete_watchlist(conn, watchlist_id)`, `async list_alerts(conn, limit=300)`, `async mark_alerts_seen(conn)`, `async mirror_groups(conn) -> dict` (keys `content`, `favicon`; excludes the empty-page hash)
- Routes: `GET /entities?kind=&q=`, `GET /entity/{id}`, `GET /watchlists`, `POST /watchlists` (form: name, kind, pattern → 303, or 400 with an error message), `POST /watchlists/{id}/delete`, `GET /alerts`, `POST /alerts/seen`, `GET /mirrors`

- [ ] **Step 1: Write the failing tests**

`app/tests/test_web_osint.py`:
```python
from helpers import label, seed_page

A, B = label(1), label(2)


async def _sighting(db, page_id, kind, value):
    async with db.acquire() as c:
        oid = await c.fetchval("SELECT onion_id FROM pages WHERE id = $1", page_id)
        eid = await c.fetchval(
            "INSERT INTO entities(kind, value) VALUES ($1, $2) ON CONFLICT (kind, value) DO UPDATE SET value = EXCLUDED.value RETURNING id",
            kind, value,
        )
        await c.execute("INSERT INTO entity_sightings(entity_id, onion_id, page_id) VALUES ($1, $2, $3)", eid, oid, page_id)
        return eid


async def test_entities_list_filter_and_detail(db, client):
    _, pa, _ = await seed_page(db, A, title="Shop A")
    _, pb, _ = await seed_page(db, B, title="Shop B")
    eid = await _sighting(db, pa, "btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    await _sighting(db, pb, "btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    await _sighting(db, pb, "email", "ops@x.example.com")
    r = await client.get("/entities", params={"kind": "btc"})
    assert r.status_code == 200 and "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in r.text and "ops@x" not in r.text
    r = await client.get("/entities", params={"q": "ops@"})
    assert "ops@x.example.com" in r.text
    detail = await client.get(f"/entity/{eid}")
    assert detail.status_code == 200 and A in detail.text and B in detail.text
    assert (await client.get("/entity/999999")).status_code == 404


async def test_watchlist_create_backfills_and_alerts_flow(db, client):
    await seed_page(db, A, title="Leak", text="Acme Corp employee database for sale")
    r = await client.post("/watchlists", data={"name": "acme", "kind": "keyword", "pattern": "acme corp"})
    assert r.status_code == 303
    alerts = await client.get("/alerts")
    assert alerts.status_code == 200 and "acme" in alerts.text and A in alerts.text
    assert 'class="badge"' in alerts.text
    assert (await client.post("/alerts/seen")).status_code == 303
    assert 'class="badge"' not in (await client.get("/alerts")).text


async def test_fts_watchlist_backfill(db, client):
    await seed_page(db, A, text="ransomware negotiations portal")
    await client.post("/watchlists", data={"name": "rw", "kind": "fts", "pattern": "ransomware portal"})
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM alerts") == 1


async def test_watchlist_validation_errors(client):
    r = await client.post("/watchlists", data={"name": "bad", "kind": "regex", "pattern": "([unclosed"})
    assert r.status_code == 400 and "Invalid regex" in r.text
    r = await client.post("/watchlists", data={"name": "", "kind": "keyword", "pattern": "x"})
    assert r.status_code == 400
    r = await client.post("/watchlists", data={"name": "x", "kind": "sql", "pattern": "x"})
    assert r.status_code == 400


async def test_watchlist_delete(db, client):
    await client.post("/watchlists", data={"name": "tmp", "kind": "keyword", "pattern": "zzz"})
    async with db.acquire() as c:
        wid = await c.fetchval("SELECT id FROM watchlists WHERE name = 'tmp'")
    assert (await client.post(f"/watchlists/{wid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM watchlists") == 0


async def test_mirror_groups_page(db, client):
    a, _, _ = await seed_page(db, A, title="Clone")
    b, _, _ = await seed_page(db, B, title="Clone")
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET root_content_hash = 'h', favicon_hash = 42 WHERE id = ANY($1::bigint[])", [a, b])
    r = await client.get("/mirrors")
    assert r.status_code == 200 and A in r.text and B in r.text and "42" in r.text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_web_osint.py -v`
Expected: FAIL with 404s (routes not registered).

- [ ] **Step 3: Append the OSINT queries to queries.py**

Add at the top of `app/torsearch/web/queries.py`:
```python
import re

import asyncpg

from torsearch.hashing import content_hash
```

Append:
```python
WATCHLIST_KINDS = ("keyword", "regex", "fts")
_EMPTY_PAGE_HASH = content_hash("\n")


async def list_entities(conn, kind: str | None, q: str | None, limit: int = 200):
    return await conn.fetch(
        """
        SELECT e.id, e.kind, e.value, count(DISTINCT es.onion_id) AS onions, max(es.last_seen) AS last_seen
        FROM entities e JOIN entity_sightings es ON es.entity_id = e.id
        WHERE ($1::text IS NULL OR e.kind = $1) AND ($2::text IS NULL OR e.value ILIKE '%' || $2 || '%')
        GROUP BY e.id ORDER BY onions DESC, last_seen DESC LIMIT $3
        """,
        kind, q, limit,
    )


async def entity_detail(conn, entity_id: int):
    entity = await conn.fetchrow("SELECT id, kind, value FROM entities WHERE id = $1", entity_id)
    if entity is None:
        return None, []
    sightings = await conn.fetch(
        """
        SELECT o.address, o.title, o.status, p.id AS page_id, p.url, es.first_seen, es.last_seen
        FROM entity_sightings es JOIN onions o ON o.id = es.onion_id JOIN pages p ON p.id = es.page_id
        WHERE es.entity_id = $1 AND NOT o.blocked ORDER BY es.last_seen DESC LIMIT 500
        """,
        entity_id,
    )
    return entity, sightings


async def list_watchlists(conn):
    return await conn.fetch(
        "SELECT w.id, w.name, w.kind, w.pattern, w.enabled, w.created_at, "
        "(SELECT count(*) FROM alerts a WHERE a.watchlist_id = w.id) AS alerts "
        "FROM watchlists w ORDER BY w.created_at DESC"
    )


def validate_watchlist(name: str, kind: str, pattern: str) -> str | None:
    if not name.strip() or not pattern.strip():
        return "Name and pattern are required."
    if kind not in WATCHLIST_KINDS:
        return f"Kind must be one of: {', '.join(WATCHLIST_KINDS)}."
    if kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"Invalid regex: {exc}"
    return None


async def create_watchlist(conn, name: str, kind: str, pattern: str) -> int:
    return await conn.fetchval(
        "INSERT INTO watchlists(name, kind, pattern) VALUES ($1, $2, $3) RETURNING id", name, kind, pattern
    )


async def backfill_watchlist(conn, watchlist_id: int) -> int:
    w = await conn.fetchrow("SELECT kind, pattern FROM watchlists WHERE id = $1", watchlist_id)
    condition = {
        "fts": "p.tsv @@ websearch_to_tsquery('english', $2)",
        "keyword": "strpos(lower(coalesce(s.title, '') || ' ' || s.body_text), lower($2)) > 0",
        "regex": "(coalesce(s.title, '') || ' ' || s.body_text) ~* $2",
    }[w["kind"]]
    try:
        async with conn.transaction():
            result = await conn.execute(
                f"INSERT INTO alerts(watchlist_id, snapshot_id) SELECT $1, s.id FROM pages p "
                f"JOIN snapshots s ON s.id = p.latest_snapshot_id WHERE {condition} ON CONFLICT DO NOTHING",
                watchlist_id, w["pattern"],
            )
    except asyncpg.PostgresError:
        return 0
    return int(result.split()[-1])


async def delete_watchlist(conn, watchlist_id: int) -> None:
    await conn.execute("DELETE FROM watchlists WHERE id = $1", watchlist_id)


async def list_alerts(conn, limit: int = 300):
    return await conn.fetch(
        """
        SELECT a.id, a.created_at, a.seen, w.name AS watchlist, s.id AS snapshot_id, s.title, p.url, o.address
        FROM alerts a
        JOIN watchlists w ON w.id = a.watchlist_id
        JOIN snapshots s ON s.id = a.snapshot_id
        JOIN pages p ON p.id = s.page_id
        JOIN onions o ON o.id = p.onion_id
        WHERE NOT o.blocked
        ORDER BY a.seen, a.created_at DESC LIMIT $1
        """,
        limit,
    )


async def mark_alerts_seen(conn) -> None:
    await conn.execute("UPDATE alerts SET seen = true WHERE NOT seen")


async def mirror_groups(conn) -> dict:
    content = await conn.fetch(
        """
        SELECT root_content_hash AS key, count(*) AS n, max(title) AS title,
               array_agg(address ORDER BY first_seen) AS addresses
        FROM onions WHERE NOT blocked AND root_content_hash IS NOT NULL AND root_content_hash <> $1
        GROUP BY root_content_hash HAVING count(*) > 1 ORDER BY n DESC LIMIT 100
        """,
        _EMPTY_PAGE_HASH,
    )
    favicon = await conn.fetch(
        """
        SELECT favicon_hash AS key, count(*) AS n, max(title) AS title,
               array_agg(address ORDER BY first_seen) AS addresses
        FROM onions WHERE NOT blocked AND favicon_hash IS NOT NULL
        GROUP BY favicon_hash HAVING count(*) > 1 ORDER BY n DESC LIMIT 100
        """
    )
    return {"content": content, "favicon": favicon}
```

- [ ] **Step 4: Implement routes/osint.py and register it**

`app/torsearch/web/routes/osint.py`:
```python
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.entities import ENTITY_KINDS
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()


@router.get("/entities", response_class=HTMLResponse)
async def entities_page(request: Request, kind: str = "", q: str = "", conn=Depends(get_conn)):
    kind_filter = kind if kind in ENTITY_KINDS else None
    q_filter = q.replace("\x00", "").strip()[:200] or None
    rows = await queries.list_entities(conn, kind_filter, q_filter)
    return await render(request, conn, "entities.html", rows=rows, kind=kind_filter, q=q_filter or "", kinds=ENTITY_KINDS)


@router.get("/entity/{entity_id}", response_class=HTMLResponse)
async def entity_page(request: Request, entity_id: int, conn=Depends(get_conn)):
    entity, sightings = await queries.entity_detail(conn, entity_id)
    if entity is None:
        raise HTTPException(status_code=404)
    return await render(request, conn, "entity.html", e=entity, sightings=sightings)


@router.get("/watchlists", response_class=HTMLResponse)
async def watchlists_page(request: Request, backfilled: int | None = None, conn=Depends(get_conn)):
    return await render(
        request, conn, "watchlists.html", watchlists=await queries.list_watchlists(conn),
        kinds=queries.WATCHLIST_KINDS, error=None, form={}, backfilled=backfilled,
    )


@router.post("/watchlists")
async def create_watchlist(
    request: Request, name: str = Form(""), kind: str = Form("keyword"), pattern: str = Form(""),
    conn=Depends(get_conn),
):
    error = queries.validate_watchlist(name, kind, pattern)
    if error:
        return await render(
            request, conn, "watchlists.html", status_code=400, watchlists=await queries.list_watchlists(conn),
            kinds=queries.WATCHLIST_KINDS, error=error, form={"name": name, "kind": kind, "pattern": pattern},
            backfilled=None,
        )
    wid = await queries.create_watchlist(conn, name.strip(), kind, pattern.strip())
    backfilled = await queries.backfill_watchlist(conn, wid)
    return RedirectResponse(f"/watchlists?backfilled={backfilled}", status_code=303)


@router.post("/watchlists/{watchlist_id}/delete")
async def delete_watchlist(watchlist_id: int, conn=Depends(get_conn)):
    await queries.delete_watchlist(conn, watchlist_id)
    return RedirectResponse("/watchlists", status_code=303)


@router.get("/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "alerts.html", alerts=await queries.list_alerts(conn))


@router.post("/alerts/seen")
async def alerts_seen(conn=Depends(get_conn)):
    await queries.mark_alerts_seen(conn)
    return RedirectResponse("/alerts", status_code=303)


@router.get("/mirrors", response_class=HTMLResponse)
async def mirrors_page(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "mirrors.html", **await queries.mirror_groups(conn))
```

In `app/torsearch/web/app.py`:
```python
from torsearch.web.routes import onions, osint, search

ROUTERS = (search.router, onions.router, osint.router)
```

- [ ] **Step 5: Write the templates**

`app/torsearch/web/templates/entities.html`:
```html
{% extends "base.html" %}
{% block title %}Entities – localscanner{% endblock %}
{% block content %}
<form class="search" action="/entities" method="get">
  <select name="kind"><option value="">all kinds</option>
    {% for k in kinds %}<option value="{{ k }}" {% if k == kind %}selected{% endif %}>{{ k }}</option>{% endfor %}</select>
  <input name="q" value="{{ q }}" placeholder="value contains…">
  <button>Filter</button>
</form>
<table>
  <tr><th>Kind</th><th>Value</th><th>Onions</th><th>Last seen</th></tr>
  {% for e in rows %}
  <tr><td>{{ e.kind }}</td><td><a href="/entity/{{ e.id }}"><code>{{ e.value }}</code></a></td><td>{{ e.onions }}</td><td>{{ e.last_seen|ago }}</td></tr>
  {% else %}<tr><td colspan="4" class="muted">No entities.</td></tr>{% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/entity.html`:
```html
{% extends "base.html" %}
{% block title %}{{ e.kind }} entity – localscanner{% endblock %}
{% block content %}
<h1>{{ e.kind }}</h1>
<p><code>{{ e.value }}</code></p>
<table>
  <tr><th>Onion</th><th>Title</th><th>Status</th><th>Page</th><th>First seen</th><th>Last seen</th></tr>
  {% for s in sightings %}
  <tr><td><a href="/onion/{{ s.address }}"><code>{{ s.address }}</code></a></td><td>{{ s.title or "" }}</td>
      <td><span class="status {{ s.status }}">{{ s.status }}</span></td>
      <td><a href="/page/{{ s.page_id }}"><code>{{ s.url }}</code></a></td><td>{{ s.first_seen|dt }}</td><td>{{ s.last_seen|dt }}</td></tr>
  {% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/watchlists.html`:
```html
{% extends "base.html" %}
{% block title %}Watchlists – localscanner{% endblock %}
{% block content %}
<h1>Watchlists</h1>
{% if error %}<p class="flash err">{{ error }}</p>{% endif %}
{% if backfilled is not none %}<p class="flash">Watchlist saved. {{ backfilled }} existing pages matched.</p>{% endif %}
<form method="post" action="/watchlists" class="search">
  <input name="name" placeholder="name" value="{{ form.name or '' }}">
  <select name="kind">{% for k in kinds %}<option value="{{ k }}" {% if k == form.kind %}selected{% endif %}>{{ k }}</option>{% endfor %}</select>
  <input name="pattern" placeholder="keyword, regex or search query" value="{{ form.pattern or '' }}" size="40">
  <button>Add</button>
</form>
<p class="muted">keyword = case-insensitive substring · regex = case-insensitive regular expression · fts = search-box syntax ("quoted phrase", -exclude, OR)</p>
<table>
  <tr><th>Name</th><th>Kind</th><th>Pattern</th><th>Alerts</th><th>Created</th><th></th></tr>
  {% for w in watchlists %}
  <tr><td>{{ w.name }}</td><td>{{ w.kind }}</td><td><code>{{ w.pattern }}</code></td><td>{{ w.alerts }}</td><td>{{ w.created_at|dt }}</td>
      <td><form class="inline" method="post" action="/watchlists/{{ w.id }}/delete"><button>Delete</button></form></td></tr>
  {% else %}<tr><td colspan="6" class="muted">No watchlists yet.</td></tr>{% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/alerts.html`:
```html
{% extends "base.html" %}
{% block title %}Alerts – localscanner{% endblock %}
{% block content %}
<h1>Alerts</h1>
<form method="post" action="/alerts/seen"><button>Mark all as seen</button></form>
<table>
  <tr><th></th><th>When</th><th>Watchlist</th><th>Onion</th><th>Page</th></tr>
  {% for a in alerts %}
  <tr><td>{% if not a.seen %}<span class="status down">new</span>{% endif %}</td><td>{{ a.created_at|dt }}</td><td>{{ a.watchlist }}</td>
      <td><a href="/onion/{{ a.address }}"><code>{{ a.address }}</code></a></td>
      <td><a href="/snapshot/{{ a.snapshot_id }}">{{ a.title or a.url }}</a></td></tr>
  {% else %}<tr><td colspan="5" class="muted">No alerts.</td></tr>{% endfor %}
</table>
{% endblock %}
```

`app/torsearch/web/templates/mirrors.html`:
```html
{% extends "base.html" %}
{% block title %}Mirrors – localscanner{% endblock %}
{% block content %}
<h1>Mirror & clone clusters</h1>
<h2>Identical root page content</h2>
<table>
  <tr><th>Onions</th><th>Title</th><th>Members</th></tr>
  {% for g in content %}
  <tr><td>{{ g.n }}</td><td>{{ g.title or "" }}</td>
      <td>{% for a in g.addresses %}<a href="/onion/{{ a }}"><code>{{ a }}</code></a><br>{% endfor %}</td></tr>
  {% else %}<tr><td colspan="3" class="muted">No clusters yet.</td></tr>{% endfor %}
</table>
<h2>Shared favicon</h2>
<table>
  <tr><th>Favicon hash</th><th>Onions</th><th>Title</th><th>Members</th></tr>
  {% for g in favicon %}
  <tr><td><code>{{ g.key }}</code></td><td>{{ g.n }}</td><td>{{ g.title or "" }}</td>
      <td>{% for a in g.addresses %}<a href="/onion/{{ a }}"><code>{{ a }}</code></a><br>{% endfor %}</td></tr>
  {% else %}<tr><td colspan="4" class="muted">No clusters yet.</td></tr>{% endfor %}
</table>
{% endblock %}
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test tests/test_web_osint.py tests/test_web_onions.py tests/test_web_search.py -v`
Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add app/torsearch/web app/tests/test_web_osint.py
git commit -m "feat: entity pivots, watchlists with backfill, alerts and mirror clusters

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 20: Web — admin (seeds, blocklist rules/sources, manual block, recrawl, re-run seeders)

**Files:**
- Create: `app/torsearch/web/routes/admin.py`, `app/torsearch/web/templates/admin.html`
- Modify: `app/torsearch/store.py` (append `apply_content_rules`), `app/torsearch/web/queries.py` (append `admin_overview`), `app/torsearch/web/app.py` (add `admin.router`)
- Test: `app/tests/test_web_admin.py`

**Interfaces:**
- Consumes: `register_onions`, `block_onion` (Task 9); `load_blocklist`, `parse_entry`, `Blocklist` (Task 6); `extract_onions` (Task 2); `BLOCKLIST_JOB` (Task 16)
- Produces (store.py): `async apply_content_rules(conn, blocklist: Blocklist) -> int` (blocks onions whose latest snapshot text matches a `block` rule; returns the count)
- Produces (queries.py): `async admin_overview(conn) -> dict` (keys `rules, sources, manual_entries, runs`)
- Routes (all POST routes redirect 303 to `/admin?msg=...` unless noted):
  - `GET /admin`
  - `POST /admin/seeds` (form `text`: registered with source `manual-ui`)
  - `POST /admin/rules` (form `kind, pattern, action`; 400 on invalid input), `POST /admin/rules/{id}/delete`, `POST /admin/apply-rules`
  - `POST /admin/blocklist-sources` (form `location`; also deletes the `blocklists` seed_runs row so the seeder reloads within 60 s), `POST /admin/blocklist-sources/{id}/delete`
  - `POST /admin/block` (form `entry`: onion address/URL or md5/sha256 hex; a manual entry with `source_id` NULL, and blocks the stored onion immediately when it is an address)
  - `POST /admin/recrawl/{address}` (redirects to the onion page)
  - `POST /admin/run-seeders` (deletes all `seed_runs` rows)

- [ ] **Step 1: Write the failing tests**

`app/tests/test_web_admin.py`:
```python
from helpers import label, onion_id, seed_page
from torsearch.blocklist import Blocklist, Rule
from torsearch.store import apply_content_rules

A, B, C = label(1), label(2), label(3)


async def test_apply_content_rules_blocks_only_on_block_action(db):
    await seed_page(db, A, text="forbidden material")
    await seed_page(db, B, text="flag me")
    async with db.acquire() as c:
        n = await apply_content_rules(c, Blocklist(rules=[Rule(1, "keyword", "forbidden", "block"), Rule(2, "keyword", "flag", "flag")]))
        assert n == 1
        rows = {r["address"]: r["blocked"] for r in await c.fetch("SELECT address, blocked FROM onions")}
        assert rows == {A: True, B: False}
        assert await apply_content_rules(c, Blocklist()) == 0


async def test_admin_page_renders(client):
    assert (await client.get("/admin")).status_code == 200


async def test_add_seeds(db, client):
    r = await client.post("/admin/seeds", data={"text": f"{A}\nsee http://{B}.onion/x\njunk"})
    assert r.status_code == 303
    async with db.acquire() as c:
        rows = await c.fetch("SELECT o.address FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE s.source = 'manual-ui'")
    assert {r["address"] for r in rows} == {A, B}


async def test_rules_add_apply_and_delete(db, client):
    await seed_page(db, A, text="forbidden stuff")
    assert (await client.post("/admin/rules", data={"kind": "regex", "pattern": "([", "action": "block"})).status_code == 400
    assert (await client.post("/admin/rules", data={"kind": "keyword", "pattern": "x", "action": "nuke"})).status_code == 400
    assert (await client.post("/admin/rules", data={"kind": "keyword", "pattern": "forbidden", "action": "block"})).status_code == 303
    assert (await client.post("/admin/apply-rules")).status_code == 303
    assert A not in (await client.get("/search", params={"q": "forbidden"})).text
    async with db.acquire() as c:
        rid = await c.fetchval("SELECT id FROM blocklist_rules")
    assert (await client.post(f"/admin/rules/{rid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_rules") == 0


async def test_manual_block_hides_onion(db, client):
    await seed_page(db, A, text="target")
    r = await client.post("/admin/block", data={"entry": f"http://{A}.onion/"})
    assert r.status_code == 303
    assert (await client.get(f"/onion/{A}")).status_code == 404
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_entries WHERE value = $1 AND source_id IS NULL", A) == 1
    assert (await client.post("/admin/block", data={"entry": "not valid"})).status_code == 400


async def test_blocklist_source_add_triggers_reload_and_delete(db, client):
    async with db.acquire() as c:
        await c.execute("INSERT INTO seed_runs(source, last_run, found) VALUES ('blocklists', now(), 0)")
    r = await client.post("/admin/blocklist-sources", data={"location": "https://example.org/list.txt"})
    assert r.status_code == 303
    async with db.acquire() as c:
        sid = await c.fetchval("SELECT id FROM blocklist_sources WHERE location = 'https://example.org/list.txt'")
        assert sid is not None
        assert await c.fetchval("SELECT count(*) FROM seed_runs WHERE source = 'blocklists'") == 0
    assert (await client.post(f"/admin/blocklist-sources/{sid}/delete")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM blocklist_sources") == 0


async def test_recrawl_and_run_seeders(db, client):
    oid = await onion_id(db, C)
    async with db.acquire() as c:
        await c.execute("UPDATE onions SET next_crawl_at = now() + interval '7 days', locked_until = now() + interval '1 hour' WHERE id = $1", oid)
        await c.execute("INSERT INTO seed_runs(source, last_run, found) VALUES ('x', now(), 1)")
    r = await client.post(f"/admin/recrawl/{C}")
    assert r.status_code == 303 and r.headers["location"] == f"/onion/{C}"
    assert (await client.post("/admin/run-seeders")).status_code == 303
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT next_crawl_at <= now() AS due, locked_until FROM onions WHERE id = $1", oid)
        assert row["due"] and row["locked_until"] is None
        assert await c.fetchval("SELECT count(*) FROM seed_runs") == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose --profile test run --rm test tests/test_web_admin.py -v`
Expected: FAIL, `ImportError: cannot import name 'apply_content_rules'`.

- [ ] **Step 3: Append apply_content_rules to store.py**

Append to `app/torsearch/store.py`:
```python
async def apply_content_rules(conn, blocklist: Blocklist) -> int:
    """Block onions whose latest snapshot text matches a 'block' rule. Returns onions blocked."""
    block_rules = [r for r in blocklist.rules if r.action == "block"]
    if not block_rules:
        return 0
    matcher = Blocklist(rules=block_rules)
    to_block: dict[int, int] = {}
    async with conn.transaction():
        async for row in conn.cursor(
            "SELECT p.onion_id, s.title, s.body_text FROM pages p "
            "JOIN snapshots s ON s.id = p.latest_snapshot_id JOIN onions o ON o.id = p.onion_id "
            "WHERE NOT o.blocked"
        ):
            if row["onion_id"] in to_block:
                continue
            hits = matcher.check_content(row["title"] or "", row["body_text"])
            if hits:
                to_block[row["onion_id"]] = hits[0].rule_id
    for oid, rule_id in to_block.items():
        await block_onion(conn, oid, f"rule:{rule_id}")
    return len(to_block)
```

- [ ] **Step 4: Append admin_overview to queries.py**

```python
async def admin_overview(conn) -> dict:
    return {
        "rules": await conn.fetch("SELECT id, kind, pattern, action, created_at FROM blocklist_rules ORDER BY id"),
        "sources": await conn.fetch("SELECT id, location, last_loaded, entry_count FROM blocklist_sources ORDER BY id"),
        "manual_entries": await conn.fetch(
            "SELECT value, algo FROM blocklist_entries WHERE source_id IS NULL ORDER BY value LIMIT 500"
        ),
        "runs": await conn.fetch("SELECT source, last_run, found, error FROM seed_runs ORDER BY source"),
    }
```

- [ ] **Step 5: Implement routes/admin.py and register it**

`app/torsearch/web/routes/admin.py`:
```python
import re
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.blocklist import Blocklist, load_blocklist, parse_entry
from torsearch.onion import extract_onions
from torsearch.seeder.runner import BLOCKLIST_JOB
from torsearch.store import apply_content_rules, block_onion, register_onions
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter(prefix="/admin")


def _back(msg: str) -> RedirectResponse:
    return RedirectResponse(f"/admin?msg={quote(msg)}", status_code=303)


async def _page(request, conn, *, msg=None, error=None, status_code=200):
    return await render(
        request, conn, "admin.html", status_code=status_code, msg=msg, error=error, **await queries.admin_overview(conn)
    )


@router.get("", response_class=HTMLResponse)
async def admin_page(request: Request, msg: str | None = None, conn=Depends(get_conn)):
    return await _page(request, conn, msg=msg)


@router.post("/seeds")
async def add_seeds(text: str = Form(""), conn=Depends(get_conn)):
    labels = extract_onions(text)
    for line in text.splitlines():
        entry = parse_entry(line)
        if entry and entry[1] == "addr":
            labels.add(entry[0])
    blocklist = await load_blocklist(conn)
    new = await register_onions(conn, [(lbl, "manual-ui", None) for lbl in labels], blocklist)
    return _back(f"{len(labels)} valid onions submitted, {new} new")


@router.post("/rules")
async def add_rule(
    request: Request, kind: str = Form(""), pattern: str = Form(""), action: str = Form(""), conn=Depends(get_conn)
):
    error = None
    if kind not in ("keyword", "regex") or action not in ("block", "flag") or not pattern.strip():
        error = "Kind must be keyword/regex, action block/flag, and a pattern is required."
    elif kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            error = f"Invalid regex: {exc}"
    if error:
        return await _page(request, conn, error=error, status_code=400)
    await conn.execute(
        "INSERT INTO blocklist_rules(kind, pattern, action) VALUES ($1, $2, $3)", kind, pattern.strip(), action
    )
    return _back("Rule added. It applies to newly crawled pages; use 'Apply block rules now' for existing ones.")


@router.post("/rules/{rule_id}/delete")
async def delete_rule(rule_id: int, conn=Depends(get_conn)):
    await conn.execute("DELETE FROM blocklist_rules WHERE id = $1", rule_id)
    return _back("Rule deleted.")


@router.post("/apply-rules")
async def apply_rules(conn=Depends(get_conn)):
    blocked = await apply_content_rules(conn, await load_blocklist(conn))
    return _back(f"{blocked} onions blocked by content rules.")


@router.post("/blocklist-sources")
async def add_blocklist_source(location: str = Form(""), conn=Depends(get_conn)):
    location = location.strip()
    if location:
        await conn.execute("INSERT INTO blocklist_sources(location) VALUES ($1) ON CONFLICT DO NOTHING", location)
        await conn.execute("DELETE FROM seed_runs WHERE source = $1", BLOCKLIST_JOB)
    return _back("Blocklist source added; the seeder will load it within a minute.")


@router.post("/blocklist-sources/{source_id}/delete")
async def delete_blocklist_source(source_id: int, conn=Depends(get_conn)):
    await conn.execute("DELETE FROM blocklist_sources WHERE id = $1", source_id)
    return _back("Blocklist source removed. Onions it already blocked stay blocked.")


@router.post("/block")
async def block_entry(request: Request, entry: str = Form(""), conn=Depends(get_conn)):
    parsed = parse_entry(entry)
    if parsed is None:
        return await _page(request, conn, error="Enter an onion address/URL or an MD5/SHA-256 hex hash.", status_code=400)
    value, algo = parsed
    await conn.execute(
        "INSERT INTO blocklist_entries(value, algo, source_id) VALUES ($1, $2, NULL) ON CONFLICT DO NOTHING", value, algo
    )
    single = Blocklist({(value, algo)})
    blocked = 0
    for row in await conn.fetch("SELECT id, address FROM onions WHERE NOT blocked"):
        if single.address_blocked(row["address"]):
            await block_onion(conn, row["id"], "manual")
            blocked += 1
    return _back(f"Blocklist entry added; {blocked} stored onion(s) blocked.")


@router.post("/recrawl/{address}")
async def recrawl(address: str, conn=Depends(get_conn)):
    address = address.lower().removesuffix(".onion")
    await conn.execute(
        "UPDATE onions SET next_crawl_at = now(), locked_until = NULL WHERE address = $1 AND NOT blocked", address
    )
    return RedirectResponse(f"/onion/{address}", status_code=303)


@router.post("/run-seeders")
async def run_seeders(conn=Depends(get_conn)):
    await conn.execute("DELETE FROM seed_runs")
    return _back("All discovery sources will re-run within a minute.")
```

In `app/torsearch/web/app.py`:
```python
from torsearch.web.routes import admin, onions, osint, search

ROUTERS = (search.router, onions.router, osint.router, admin.router)
```

- [ ] **Step 6: Write the admin template**

`app/torsearch/web/templates/admin.html`:
```html
{% extends "base.html" %}
{% block title %}Admin – localscanner{% endblock %}
{% block content %}
<h1>Admin</h1>
{% if msg %}<p class="flash">{{ msg }}</p>{% endif %}
{% if error %}<p class="flash err">{{ error }}</p>{% endif %}

<h2>Add seeds</h2>
<form method="post" action="/admin/seeds">
  <textarea name="text" placeholder="One onion per line, or paste any text containing onion addresses"></textarea>
  <button>Add seeds</button>
</form>
<form class="inline" method="post" action="/admin/run-seeders"><button>Re-run all discovery sources now</button></form>

<h2>Blocklist</h2>
<p class="muted">Empty by default. Nothing is filtered unless you add rules, sources or entries here (or set BLOCKLIST_SOURCES).</p>

<h3>Content rules</h3>
<form method="post" action="/admin/rules" class="search">
  <select name="kind"><option>keyword</option><option>regex</option></select>
  <input name="pattern" placeholder="pattern" size="40">
  <select name="action"><option>block</option><option>flag</option></select>
  <button>Add rule</button>
</form>
<form class="inline" method="post" action="/admin/apply-rules"><button>Apply block rules to existing content now</button></form>
<table>
  <tr><th>Kind</th><th>Pattern</th><th>Action</th><th>Added</th><th></th></tr>
  {% for r in rules %}
  <tr><td>{{ r.kind }}</td><td><code>{{ r.pattern }}</code></td><td>{{ r.action }}</td><td>{{ r.created_at|dt }}</td>
      <td><form class="inline" method="post" action="/admin/rules/{{ r.id }}/delete"><button>Delete</button></form></td></tr>
  {% else %}<tr><td colspan="5" class="muted">No rules.</td></tr>{% endfor %}
</table>

<h3>Blocklist sources</h3>
<form method="post" action="/admin/blocklist-sources" class="search">
  <input name="location" placeholder="https://… or /path/in/container.txt" size="50">
  <button>Add source</button>
</form>
<table>
  <tr><th>Location</th><th>Entries</th><th>Last loaded</th><th></th></tr>
  {% for s in sources %}
  <tr><td><code>{{ s.location }}</code></td><td>{{ s.entry_count }}</td><td>{{ s.last_loaded|ago }}</td>
      <td><form class="inline" method="post" action="/admin/blocklist-sources/{{ s.id }}/delete"><button>Remove</button></form></td></tr>
  {% else %}<tr><td colspan="4" class="muted">No sources.</td></tr>{% endfor %}
</table>

<h3>Manual entries</h3>
<form method="post" action="/admin/block" class="search">
  <input name="entry" placeholder="onion address / URL, or md5 / sha256 hex" size="60">
  <button>Block</button>
</form>
<table>
  <tr><th>Value</th><th>Type</th></tr>
  {% for e in manual_entries %}<tr><td><code>{{ e.value }}</code></td><td>{{ e.algo }}</td></tr>
  {% else %}<tr><td colspan="2" class="muted">None.</td></tr>{% endfor %}
</table>

<h2>Discovery runs</h2>
<table>
  <tr><th>Source</th><th>Last run</th><th>Candidates</th><th>Error</th></tr>
  {% for r in runs %}<tr><td>{{ r.source }}</td><td>{{ r.last_run|ago }}</td><td>{{ r.found }}</td><td class="err">{{ r.error or "" }}</td></tr>{% endfor %}
</table>
{% endblock %}
```

- [ ] **Step 7: Run tests to verify they pass**

Run: `docker compose --profile test run --rm test -q`
Expected: the entire suite passes.

- [ ] **Step 8: Commit**

```bash
git add app/torsearch/store.py app/torsearch/web app/tests/test_web_admin.py
git commit -m "feat: admin UI for seeds, blocklist rules/sources, manual blocks and recrawls

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 21: README + end-to-end smoke run

**Files:**
- Create: `README.md`, `scripts/smoke.sh`
- Modify: `.gitignore` (add `seeds/smoke.txt`)

**Interfaces:**
- Consumes: the whole stack.

- [ ] **Step 1: Write scripts/smoke.sh**

```bash
#!/usr/bin/env bash
# End-to-end smoke test: brings the stack up, seeds two long-lived onions,
# waits for Tor + crawl, and checks DB state and the web UI.
set -euo pipefail
cd "$(dirname "$0")/.."

cat > seeds/smoke.txt <<'EOF'
# Written by scripts/smoke.sh - well-known, long-lived onions
duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion
2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion
EOF

docker compose up -d --build

sql() { docker compose exec -T postgres psql -U torsearch -d torsearch -tAc "$1"; }

echo "waiting for at least one healthy Tor instance (up to 10 min)..."
healthy=0
for _ in $(seq 1 60); do
  healthy=$(docker compose ps --format '{{.Service}} {{.Health}}' | grep -c '^tor[0-9] healthy' || true)
  [ "$healthy" -ge 1 ] && break
  sleep 10
done
echo "healthy tor instances: $healthy"

SMOKE="'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad','2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid'"
echo "waiting for smoke onions to be crawled (up to 15 min)..."
crawled=0
for _ in $(seq 1 90); do
  crawled=$(sql "SELECT count(*) FROM onions WHERE address IN ($SMOKE) AND last_crawled IS NOT NULL")
  [ "$crawled" -ge 1 ] && break
  sleep 10
done

echo "--- seed runs";      sql "SELECT source, found, coalesce(error, '') FROM seed_runs ORDER BY source"
echo "--- onion status";   sql "SELECT status, count(*) FROM onions GROUP BY status"
echo "--- pages";          sql "SELECT count(*) FROM pages"
echo "--- probes";         sql "SELECT count(*) FROM probes"

curl -sf "http://127.0.0.1:8080/" > /dev/null && echo "web: home OK"
curl -sf "http://127.0.0.1:8080/search?q=duckduckgo" | grep -qi duckduckgo && echo "web: search OK"

if [ "$crawled" -lt 1 ]; then
  echo "FAIL: no smoke onion was crawled"; exit 1
fi
echo "SMOKE PASSED"
```

Run `chmod +x scripts/smoke.sh` and add `seeds/smoke.txt` to `.gitignore`.

- [ ] **Step 2: Write README.md**

The README must cover these sections, with concrete commands:
1. **What it is:** a local Tor OSINT search engine, with a one-paragraph feature list (discovery, crawling of metadata and body, uptime history, entities, change tracking, watchlists, mirror detection).
2. **Quick start:**
   ```bash
   cp .env.example .env        # optional; defaults work
   docker compose up -d --build
   open http://127.0.0.1:8080  # Tor bootstrap takes 1-3 minutes; discovery starts immediately after
   ```
3. **Architecture:** the service table (tor1-3, postgres, migrate, seeder, crawler, monitor, web) and the network isolation note: app containers are on an `internal` network and can only reach the internet through Tor.
4. **Discovery sources:** every entry in `URL_SOURCES`, `GITHUB_REPOS`, `SEARCH_ENGINES`, Onion-Location/Tranco, the manual `seeds/*.txt` files, the Admin "Add seeds" form, `SEED_URLS`, and snowballing from crawled pages. Each onion keeps its provenance in `onion_sources`, and the reliability score uses the count of independent sources.
5. **Configuration:** a table of every `.env.example` variable with its default and meaning.
6. **Blocklist:** ships empty. Explain how to enable it with `BLOCKLIST_SOURCES` (the Ahmia example), with Admin content rules (keyword/regex, block or flag), and with manual entries. Blocking purges stored pages for that onion and stops crawling and probing it. Removing a source does not unblock onions.
7. **Uptime tracking:** the probe schedule table, the retry on a second Tor instance, the meaning of extended SOCKS errors, and daily rollups kept forever while raw probes are kept for `PROBE_RETENTION_DAYS`.
8. **Operations:**
   - Logs: `docker compose logs -f crawler`.
   - psql: `docker compose exec postgres psql -U torsearch`.
   - Backup: `docker compose exec postgres pg_dump -U torsearch torsearch > backup.sql`.
   - Reset: `docker compose down -v`.
   - Scale: raise `CRAWLER_CONCURRENCY` or add `tor4` and extend `TOR_INSTANCES`.
9. **Content handling note:** it crawls text only and never downloads images or media. Raw HTML is stored compressed but never rendered, and page text is always escaped in the UI. The operator is responsible for what they index and for configuring the blocklist to suit their legal context.
10. **Development:**
    - Run the tests with `docker compose --profile test run --rm test`.
    - Run the smoke test with `scripts/smoke.sh`.
    - Deliberate deviations from the design spec: plain server-rendered forms instead of htmx; migrations live in the Python package; near-duplicate threshold of 6 simhash bits instead of 3; the spec's search "first-seen" filter is provided as the `/onions` list sorted by first seen.

- [ ] **Step 3: Run the full unit/integration suite**

Run: `docker compose --profile test run --rm --build test -q`
Expected: all tests pass.

- [ ] **Step 4: Run the end-to-end smoke test**

Run: `scripts/smoke.sh`
Expected: ends with `SMOKE PASSED`. `seed runs` lists the built-in sources (some may show errors if a third-party list is down; that is acceptable and visible in the UI). The onion status counts include `up`, and pages and probes are > 0.

Then open http://127.0.0.1:8080 and manually verify:
- the home page shows non-zero onion counts and the discovery source table;
- a search for `duckduckgo` shows a result with a highlighted snippet;
- the onion page shows metadata, headers, pages and probes (the heatmap fills in as days pass);
- adding a watchlist (keyword `privacy`) reports existing matches and the Alerts badge appears;
- stopping one Tor container (`docker compose stop tor2`) still lets probes succeed, with `tor_instance` showing tor1 or tor3; afterwards run `docker compose start tor2`.

- [ ] **Step 5: Commit**

```bash
git add README.md scripts/smoke.sh .gitignore
git commit -m "docs: README and end-to-end smoke script

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```
