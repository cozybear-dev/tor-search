# Design: Local Tor OSINT Search Engine ("localscanner")

## Context
`/home/fancybear/localscanner` is empty (not a git repo). User wants a fully local, Docker-based Tor search engine for **threat intel / OSINT**: crawl onions (metadata + body), track uptime over time, discover as many reliable onions as possible, simple UI. Agreed in brainstorming:
- Stack: **Python (async) + PostgreSQL only** (FTS via tsvector/pg_trgm), FastAPI + Jinja/HTMX UI.
- OSINT v1: entity extraction, page change tracking, keyword watchlists, mirror/clone detection.
- Safety filter: **built as a pluggable blocklist, shipped empty**; user configures sources/rules. Text-only fetching (no images/media) by default.
- darknet.report: deferred (out of scope for v1). The seeder source interface makes it a drop-in module later.

## Architecture (docker-compose, internal network, UI bound to 127.0.0.1)
| Service | Role |
|---|---|
| `tor1..3` | Debian+tor image; `SocksPort 0.0.0.0:9050 IsolateSOCKSAuth ExtendedErrors`; healthcheck via onion fetch |
| `postgres` | Postgres 16, volume `pgdata`; all state incl. crawl frontier |
| `migrate` | one-shot: applies `db/migrations/*.sql` |
| `seeder` | runs at start, then every 24h |
| `crawler` | async workers, frontier = `SELECT … FOR UPDATE SKIP LOCKED` |
| `monitor` | uptime prober + daily rollup |
| `web` | FastAPI UI on `127.0.0.1:8080`; htmx + CSS vendored (no CDN) |

One Python image, entrypoint `python -m torsearch {migrate|seeder|crawler|monitor|web}`.

## Project layout
```
docker-compose.yml  .env.example  README.md
tor/Dockerfile  tor/torrc
db/migrations/001_init.sql …
app/Dockerfile  app/pyproject.toml
app/torsearch/
  config.py        # pydantic-settings from env
  db.py            # asyncpg pool + migrate runner
  onion.py         # v3 checksum validation, regex extraction, URL normalization
  tor_pool.py      # N SOCKS endpoints; per-onion SOCKS username => circuit isolation
  fetch.py         # httpx + httpx-socks (rdns), size cap, content-type gate (text/html, text/plain only), redirects within onion
  parse.py         # selectolax: title, meta/og, lang, text, links, favicon URL
  hashing.py       # sha256, 64-bit simhash, favicon mmh3
  entities.py      # BTC (base58check/bech32 validated), XMR, ETH, email, PGP (fingerprint), onion, Telegram, XMPP, Session
  blocklist.py     # sources (addr/md5/sha256 lists, URL or file) + keyword/regex rules (block|flag); empty by default
  watchlists.py    # evaluate tsquery/regex against new snapshots -> alerts
  scoring.py       # reliability score
  crawler/{frontier.py,worker.py,pipeline.py}
  monitor/{scheduler.py,prober.py,rollup.py}
  seeder/sources/  # one module per source, common interface: async def harvest() -> Iterable[(addr, source, url)]
  web/{app.py,routes/*.py,templates/*.html,static/}
tests/ (pytest, pytest-asyncio)
```

## Data model (001_init.sql)
- `onions(id, address UNIQUE, first_seen, last_seen_up, status[unknown|up|down|dead], down_since, reliability, source_count, is_hub, blocked, block_reason, favicon_hash, next_crawl_at, next_probe_at)`
- `onion_sources(onion_id, source, ref_url, first_seen)` — provenance
- `pages(id, onion_id, url UNIQUE, depth, last_crawled, latest_snapshot_id, title, tsv tsvector)` — tsv holds latest content (weights: title A, meta desc B, body C); GIN index; pg_trgm on title
- `snapshots(id, page_id, fetched_at, status_code, headers jsonb, meta jsonb, lang, server, title, body_text, raw_html bytea(zstd), content_hash, simhash bigint)` — new row only when content_hash changes
- `links(from_page_id, to_onion_id, to_url, anchor)`
- `probes(onion_id, ts, ok, status_code, latency_ms, error, socks_error, tor_instance)` indexed (onion_id, ts); `uptime_daily(onion_id, day, checks, ok)`
- `entities(id, kind, value UNIQUE(kind,value))`, `entity_sightings(entity_id, onion_id, snapshot_id, first_seen)`
- `watchlists(id, name, kind[fts|regex], pattern, enabled)`, `alerts(id, watchlist_id, snapshot_id, created_at, seen)`
- `blocklist_sources(id, name, url_or_path, format)`, `blocklist_entries(hash_or_addr, algo, source_id)`, `blocklist_rules(id, kind, pattern, action[block|flag])`

## Discovery (seeder sources)
1. real-world-onion-sites (GitHub markdown), OnionTree (YAML repo), SecureDrop directory, Tor Project onions — high-trust seeds.
2. **Onion-Location harvest**: Tranco top-N (default 20k) clearnet HEAD via Tor → `Onion-Location` / `Alt-Svc`.
3. Ahmia onion list + onion search engines (Ahmia, Torch, Haystak, etc.) queried with `SEED_KEYWORDS`; harvest result links.
4. Directory / hidden-wiki onions marked `is_hub` (re-crawled daily).
5. Manual: `seeds/*.txt` mounted volume + UI "add seeds".
6. Snowball: every crawled page — href links **and** plain-text regex matches.
All candidates pass v3 checksum validation (v2 dropped) and blocklist check before insertion.

**Reliability score** = f(uptime ratio 30d, distinct source count, age, recency of last up), used for crawl priority and search ranking.

## Crawler
Frontier ordered by (priority, next_crawl_at). Per onion: same circuit, ≤ `MAX_PAGES_PER_ONION` (50), BFS depth ≤ 3, 1–2s politeness delay, ≤2MB per page, non-text skipped. Pipeline per page: fetch → parse → blocklist rules → hash (skip if unchanged) → store snapshot + update page tsv → links/new onions → entities → watchlists → favicon hash (only favicon.ico, hashed not stored). Re-crawl: 7d normal, 1d hubs.

## Uptime monitor
Probe = GET `/` with 30s timeout. On failure retry once via a different tor instance before recording down. Record Tor extended SOCKS error (descriptor-not-found vs intro/rendezvous failure). Adaptive schedule: up or down <24h → 2h; 1–7d → 12h; 7–30d → daily; >30d → weekly + `dead`. Nightly rollup into `uptime_daily`; recompute reliability.

## Web UI
Search (websearch_to_tsquery, ts_rank_cd × reliability boost, ts_headline snippets; filters: online-only, lang, first-seen, has-entity kind) · Onion detail (metadata, headers, uptime heatmap, pages, snapshot timeline, entities, mirrors, in/out links, sources) · Snapshot diff (difflib) · Entity pivot · Watchlists & Alerts (unread badge) · Mirrors/clusters (content hash, simhash Hamming ≤3, favicon hash) · Stats dashboard · Admin (seeds, blocklist sources/rules, trigger recrawl).

## Error handling / config (Section 3)
- Error taxonomy on every fetch: timeout, socks_error(code), http_error, too_large, bad_content_type, parse_error — stored, never crash a worker; worker loop catches + logs + reschedules with backoff.
- Tor instance health tracked; unhealthy instance removed from rotation until healthcheck recovers.
- Idempotent upserts everywhere; frontier locks auto-expire (`locked_until`) so crashed workers don't strand work.
- `.env.example`: `TOR_INSTANCES`, `CRAWLER_CONCURRENCY=40`, `PROBE_CONCURRENCY=60`, `MAX_PAGES_PER_ONION`, `MAX_PAGE_BYTES`, `STORE_RAW_HTML`, `TRANCO_TOP_N`, `SEED_KEYWORDS`, `BLOCKLIST_SOURCES` (empty; Ahmia example commented).

## Implementation phases (TDD, each ends runnable)
1. Skeleton: git init, compose (tor×3, postgres, migrate), app image, config, db, migrations.
2. Core libs + unit tests: onion.py, parse.py, hashing.py, entities.py, blocklist.py, scoring.py.
3. tor_pool + fetch (tests against a local fake HTTP server via injectable transport).
4. Crawler frontier/worker/pipeline (integration tests on Postgres).
5. Monitor: scheduler, prober, rollup.
6. Seeder sources (each unit-tested with recorded fixtures).
7. Web UI: search, onion detail, diff, entities, watchlists/alerts, mirrors, stats, admin.
8. README + end-to-end smoke.

## Verification
- `pytest` unit + integration (Postgres via compose `test` profile).
- `docker compose up -d` → all services healthy; `tor*` healthchecks pass.
- Seeder logs show per-source counts; `SELECT count(*) FROM onions` grows; invalid-checksum addresses rejected.
- Known onions (Tor Project, DuckDuckGo, BBC, NYT) crawled: snapshots with title/meta/body; search at http://127.0.0.1:8080 returns them.
- `probes` rows accumulate; onion detail shows uptime heatmap; stopping a tor container → retries route to others.
- Add watchlist term → alert appears after recrawl; re-crawl unchanged page → no new snapshot; changed page → diff view works.
- Add a blocklist rule → matching onion hidden and no longer crawled/probed.
