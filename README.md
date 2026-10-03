# localscanner

A local, Docker-based OSINT search engine for the Tor network. It discovers `.onion`
services from a set of built-in and configurable sources, crawls their text content
and metadata over Tor, tracks uptime history, extracts entities (emails, crypto
addresses, PGP fingerprints, torrent magnets, IP addresses, social-media profiles),
detects near-duplicate/mirror clusters, and lets
you watch keywords/entities across the whole index with alerts. Everything runs on
your own machine; nothing about what you index or crawl leaves your Docker host
except the Tor traffic itself.

## Quick start

```bash
cp .env.example .env        # optional; defaults work
docker compose up -d --build
open http://127.0.0.1:8080  # Tor bootstrap takes 1-3 minutes; discovery starts immediately after
```

The first run creates the schema (`migrate`), then `seeder`, `crawler` and `monitor`
start working continuously in the background. The web UI is read/write (search,
onion detail, admin, watchlists) and reads the same Postgres database.

## Searching

- **Default (word search):** Postgres full-text search over titles, descriptions and
  page text. Whole words with English stemming (`ransomware` also finds
  "ransomwares"); supports `"exact phrase"`, `-exclude` and `OR`. Ranked by relevance
  and onion reliability. Scoring relevance reads each match's full-text vector, so when
  more than 2,000 pages match (common words like `bitcoin` match most of the index),
  only the 2,000 matches on the most reliable onions, online first, are ranked
  (`RANK_CANDIDATES` in `torsearch/web/queries.py`); rarer queries rank every match.
  Those 2,000 are looked for among the best 50, 400 and 3,200 onions before all of
  them (`SEARCH_TIERS`), so a common word never reads the rest of its matches. The
  ranked matches of a search are kept for 5 minutes, so turning pages is instant (and
  a repeated search can miss pages crawled in those minutes). A `"quoted phrase"` is
  slower than its words: the index can't tell word order, so each page with all the words
  is re-checked, which on a cold cache can take several seconds. Like *contains*, a search
  is cut off after 20 s with a hint to refine it.
- **Contains:** tick the *contains* box to match the query literally anywhere in a
  page's title or text, case-insensitively and mid-word (`coin` finds "bitcoin",
  `bc1q` finds wallet addresses). Needs at least 3 characters; operators aren't
  interpreted. Backed by trigram indexes on snapshot title/text (`002_trigram_search.sql`).
  Results are ordered online-first, then by reliability and crawl recency. The result
  count is shown as "20+" while more pages exist, because an exact count would
  re-scan every matching page. Rare and very common fragments return in well under a
  second; mid-frequency fragments over a large index can take several seconds, and a
  search is cut off after 20 s with a hint to refine it.

## Entities

Every crawled page is scanned for entities in its visible text, its link targets
(clearnet, `magnet:`, `mailto:` hrefs) and, for IP addresses, its response headers.
They're listed under **Entities**, on each onion's page, and usable as a search filter.
The **Entities** list is ranked from a summary the monitor refreshes every 5 minutes
(`entity_stats`), so a new sighting can take that long to appear there; an entity's own
page and each onion's page are always current.

- **Crypto & contact:** `btc`, `xmr`, `eth`, `email`, `pgp` (key fingerprints), `onion`,
  `telegram`, `xmpp`, `session`.
- **`magnet`:** keyed by BitTorrent infohash. What the page *claims* it is — the `dn`
  name (or the link text), `xl` size and trackers — is kept per sighting, so the same
  infohash labelled differently on different sites shows up side by side. Parsed from
  the URI only: nothing is looked up on the DHT or fetched from peers.
- **`ip`:** public IPv4/IPv6 only (private, loopback, documentation and multicast ranges
  are dropped). Each sighting records whether it came from a response header
  (`header:x-real-ip` — a likely deanonymizing leak), a link, or page text.
- **Social profiles:** `x` (x.com and twitter.com), `instagram`, `facebook`, `tiktok`,
  `reddit`, `youtube`, `discord` (invites), `github`, `keybase`, `whatsapp`, `signal`,
  `mastodon`. Share/intent buttons and platform pages (`/login`, `/explore`, …) are
  ignored; the entity page links to the profile.

Entities are extracted when a page's content changes. To pick up newly added kinds on
pages that haven't changed, rescan the stored raw HTML once:
`docker compose exec seeder python -m torsearch backfill-entities` (idempotent; sightings
are dated by the snapshot they came from).

## New onions

The **New** tab lists sites the crawler reached for the first time in the last 24 hours (or 3
or 7 days), newest first, each with a preview of its front page. An onion counts as new when
its front page is first fetched, not when its address is first discovered, so a site that was
down when found appears the day it comes up. The tab leaves out new addresses of sites it
already knows: when an onion's front page is identical to, or a near-duplicate of (simhash),
one reached before it, it's recorded as a mirror of that site (`onions.mirror_of`). Mirror
rotations and clone clusters make up most newly reached onions. If a new site already has
several new addresses, they're shown as one card with "+N mirrors". The summary line counts
what was hidden, and how many onions were discovered but not reached yet.

Previews are taken by the `screenshotter` service in headless Chromium, and show **layout,
colours and text only**. On a typical day most newly reached onions advertise child sexual
abuse material, so the renderer is built so that no image can ever be loaded or drawn:
Chromium has no network of its own (the page and its same-onion stylesheets are fetched
through Tor by the app, and every other request is refused), JavaScript is off, Chromium's
own image switch refuses every raster image (`data:` URIs included), and SVG drawing is hidden
by stylesheet and inline overrides the page can't outrank. Front pages whose text matches
child-abuse terms are not rendered at all. `tests/test_screenshot_render.py` paints red
through each route an image could take and checks that none reaches the screenshot.

Screenshots are JPEGs (plus a 400 px thumbnail) stored in Postgres, taken once per new site,
and retried up to 3 times when the onion doesn't load. Blocking an onion deletes its
screenshot.

Migration `006_new_onions.sql` backfills this for onions reached in the last 7 days, checking
each against every onion reached before it, which takes about 2 minutes on an index of 20k
reached onions. After that, each onion is checked once, when it's first reached.

## Architecture

| Service | Role |
|---|---|
| `tor1`, `tor2`, `tor3` | Independent Tor daemons (SOCKS5), the only containers with internet egress. |
| `postgres` | PostgreSQL 16 — onions, pages/snapshots, probes, entities, watchlists, blocklist. |
| `migrate` | Runs SQL migrations once at startup, then exits. |
| `seeder` | Runs discovery sources on a schedule, registers new onions with provenance. |
| `crawler` | Claims due onions, fetches pages through Tor, extracts text/entities/links. |
| `monitor` | Probes onions on a schedule for uptime, retries on a second Tor instance, rolls up daily uptime stats. |
| `screenshotter` | Takes image-free front-page previews of new sites in headless Chromium, fetching through Tor (see New onions). Its own image (`Dockerfile.screenshot`). |
| `web` | FastAPI + server-rendered HTML: search, onion detail, admin, watchlists/alerts. Published on `127.0.0.1:8080`. |
| `test` | Runs the pytest suite (`--profile test`, not started by default). |

**Network isolation:** `migrate`, `seeder`, `crawler`, `monitor`, `screenshotter`, `web` and
`test` attach only to the `internal` Docker network, which has no internet egress. Only
`tor1`-`tor3` also attach to the `egress` network, so every fetch the app makes —
onion or clearnet — goes through one of the Tor SOCKS proxies. `web` additionally
joins a `frontend` network solely to publish its port to `127.0.0.1:8080`.

## Discovery sources

Every onion address the system learns about is registered with its **provenance**
in `onion_sources` (source name, reference URL, first-seen time), and the
reliability score (`torsearch/scoring.py`) weights independent-source count — an
address seen from more sources scores higher. Sources, all fetched through Tor:

- **Plain pages/APIs** (`URL_SOURCES`), whose text is scanned for onion addresses:
  `torproject-onions`, `securedrop-directory`, `ahmia-onions`, `ransomware.live`,
  `ransomwatch`, `daunt` (daunt.link), and `threatfox` (abuse.ch's full IOC export, a
  zipped CSV; zip bodies are unpacked and every member scanned).
- **GitHub repositories** (`GITHUB_REPOS`) downloaded as tarballs and scanned file by
  file: `real-world-onion-sites` (alecmuffett/real-world-onion-sites — the whole repo,
  which lists far more than its README), `oniontree` (onionltd/oniontree),
  `deepdarkcti` (fastfire/deepdarkCTI), `ransomware-notes` (threatlabz/ransomware_notes:
  ransom notes carry per-victim negotiation portals that no leak site links to). Besides
  the usual text files, `.htm`/`.hta`/`.log` files and UTF-16 (BOM) text are read, since
  that's how Windows ransom notes are written.
- **GitHub repo search** (`github-search`): once a day, GitHub's repository search is
  queried for onion-list repos ("onion links", "dark web directory", …) pushed in the
  last 7 days, and each one found is downloaded and scanned the same way. New link-list
  repos appear constantly, so this picks up lists nobody has configured. It runs
  unauthenticated, so a burst of searches from a shared Tor exit can be rate-limited;
  that shows up as an error on the source only when every search fails. Searches are
  spaced 6.5 s apart (2.1 s with `GITHUB_TOKEN`) to stay under the per-minute limit.
- **GitHub backlog search** (`github-search-all`): weekly, the same queries plus topic
  searches (`topic:onion-links`, `topic:darkweb-links`, …) without the 7-day window,
  3 pages each sorted by stars, so dormant list repos are scanned too.
- **GitHub code search** (`github-code`, only when `GITHUB_TOKEN` is set): weekly, files
  anywhere on GitHub that mention onions (`onion extension:txt|md|json|csv|yml|html`, 3
  pages each); each hit's raw file is downloaded and scanned.
- **Other code forges** (`forge:codeberg`, `forge:gitlab`): weekly, Codeberg's and
  GitLab's repo search for `onion`/`darkweb`/`deepweb`, paged through every match (up to
  500 per query); matching repos' archives are downloaded and scanned like GitHub tarballs.

  All repo searches (GitHub, backlog, code search, forges) skip repos named like P2P
  node lists: a network word (`bitcoin`, `lightning`, `monero`, `electrum`, `nostr`, …)
  together with `node`/`peer`/`relay`/`seed`, e.g. `bitcoin-onion-nodes`. Those onions
  don't serve HTTP, and one such list holds ~18k addresses that would only ever probe as down.
- **Mastodon hashtags** (`mastodon`): daily, the newest posts under `#onion`, `#tor`,
  `#darkweb`, `#ransomware`, `#onionservice` and `#deepweb` on mastodon.social (5 pages
  of 40 per tag). Many infosec instances only show tag timelines to logged-in users.
- **CIRCL MISP OSINT feed** (`misp:circl`): weekly, every event in CIRCL's public MISP
  feed (about 1,700 threat reports) is fetched and scanned for onion indicators.
- **Onion search engines** (`SEARCH_ENGINES`), queried over Tor with each keyword in
  `SEED_KEYWORDS` and the result pages harvested for addresses: `ahmia`, `torch`,
  `tor66`, `onionland`. These are best-effort: onion search engines rotate addresses and change
  their query mechanics without notice (Ahmia, for example, gates search behind a
  per-session hidden token taken from its front page, which `SearchEngineSource`
  primes for automatically). If an engine's address goes stale or its results come back
  empty across a whole run, that's recorded as an error against `search:<name>` in the
  admin page's source table rather than failing silently — check there before assuming
  a missing address means the engine has nothing to offer.
- **Onion-Location / Alt-Svc / meta discovery**: the top `TRANCO_TOP_N` clearnet
  domains (from the Tranco list) are fetched and checked for an `Onion-Location`
  header, `Alt-Svc` header, or `<meta http-equiv="onion-location">` tag pointing at
  an onion mirror.
- **Wayback tor2web backfill** (`wayback-tor2web`): weekly, the Wayback Machine's CDX
  index is queried for every capture under old tor2web gateway domains (`onion.ly`,
  `onion.ws`, `onion.pet`, …), which served onions as `<address>.onion.ly`. Those
  gateways are defunct and nearly every onion found this way is long dead — it's a
  historical record, so the index also covers onions that existed before you started
  crawling. They're probed like any other onion and age out to `dead` after 30 days.
- **Manual seed files**: any `*.txt` file dropped into `seeds/` (mounted read-only
  into the `seeder` container). Only onion addresses seed discovery here — one onion
  address/URL per line, or any text containing onion URLs; blocklist entries belong in
  `BLOCKLIST_SOURCES`/the admin UI instead, not in these files.
- **The Admin "Add seeds" form** in the web UI, which registers pasted addresses
  directly.
- **`SEED_URLS`**: extra comma-separated URLs (fetched via Tor) whose text is
  scanned for onion addresses, same as `URL_SOURCES`.
- **Snowballing**: every link the crawler finds on a page it already fetched is a
  candidate for a new onion, so the frontier grows organically from crawled content
  as well as from the sources above. Each crawl of an onion fetches pages it has never
  stored before first — including deep URLs other onions link to — ahead of pages it
  already has, so a site bigger than `MAX_PAGES_PER_ONION` is covered progressively
  over successive recrawls rather than re-fetching the same first pages every time.
  Those known deep URLs are also tried when an onion's root page returns an error.
- **Page markup and headers** (`markup:<onion>`): onions that appear in a crawled page
  but not as a link or visible text, such as inside `<script>` blocks, HTML comments,
  `src`/`action`/`data-*` attributes, or response headers like `Content-Security-Policy`.
  They're registered with their own `markup:` provenance and don't count as outbound links
  (no `links` rows, no effect on the hub threshold). Pages crawled before this existed can be
  rescanned once from their stored raw HTML:
  `docker compose exec seeder python -m torsearch backfill-markup` (idempotent; roughly
  20 minutes per 400k stored pages).

The admin page's **Discovery runs** table shows, per source, how many of its onions are
**not linked by crawl**: no crawled page links to, mentions, embeds (`markup:`) or
redirects to them. That's what the index would lose without the source, and how many of
those were ever up. A source that stays near zero there adds nothing the crawl
wouldn't find on its own.

## Configuration

All variables live in `.env` (copy `.env.example`); every one has a default in
`torsearch/config.py`, so `.env` is optional.

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `postgresql://torsearch:torsearch@postgres:5432/torsearch` | Postgres connection string. |
| `TOR_INSTANCES` | `tor1:9050,tor2:9050,tor3:9050` | Comma-separated SOCKS5 endpoints used for circuits. |
| `CRAWLER_CONCURRENCY` | `40` | Concurrent crawl fetches. |
| `PROBE_CONCURRENCY` | `60` | Concurrent uptime probes. |
| `MAX_PAGES_PER_ONION` | `50` | Max pages fetched per onion per crawl. |
| `MAX_DEPTH` | `3` | Max link depth from an onion's root page. |
| `MAX_PAGE_BYTES` | `2000000` | Max bytes read per page fetch. |
| `STORE_RAW_HTML` | `true` | Store zstd-compressed raw HTML (never rendered) alongside extracted text. |
| `FETCH_TIMEOUT` | `45` | Per-request timeout (seconds) for crawl fetches. |
| `PROBE_TIMEOUT` | `30` | Per-request timeout (seconds) for uptime probes. |
| `POLITENESS_DELAY` | `1.5` | Delay (seconds) between requests to the same onion. |
| `HUB_THRESHOLD` | `20` | Outbound-link count above which an onion is flagged as a hub (recrawled daily, prioritized). |
| `TRANCO_TOP_N` | `20000` | How many Tranco top-domains to check for Onion-Location. |
| `SEED_KEYWORDS` | `forum,market,leak,ransomware,wiki,directory,news,bitcoin,hacking,paste,carding,exploit` | Keywords queried against the onion search engines. |
| `SEED_URLS` | *(empty)* | Extra comma-separated URLs to scan for onion addresses. |
| `GITHUB_TOKEN` | *(empty)* | Optional GitHub token (no scopes needed). Sent only to `api.github.com`; raises search rate limits and enables the `github-code` source. |
| `BLOCKLIST_SOURCES` | *(empty)* | Comma-separated blocklist URLs/paths (see Blocklist below). Empty by default — nothing is filtered. |
| `PROBE_RETENTION_DAYS` | `90` | How long raw probe rows are kept before pruning (daily rollups are kept forever). |
| `SCREENSHOT_CONCURRENCY` | `2` | Front-page previews rendered at once by the screenshotter. |
| `SCREENSHOT_TIMEOUT` | `90` | Seconds a preview's page may take to load before the attempt fails. |
| `ALLOWED_HOSTS` | `127.0.0.1,localhost,test` | Hosts the web UI answers to (`Host` header). Change only if you access it through a different hostname. |

## Blocklist

The blocklist ships **empty**: nothing is filtered unless you configure it. There
are three ways to add entries:

1. **`BLOCKLIST_SOURCES`** — comma-separated URLs or file paths, one entry per line
   (onion address, or an MD5/SHA-256 hex hash of the address). Example, using
   Ahmia's published list of banned onion domains (verify the current URL on
   ahmia.fi first):
   ```
   BLOCKLIST_SOURCES=https://ahmia.fi/blacklist/banned/
   ```
2. **Admin content rules** — keyword or regex rules against page title/text, each
   with an action of `block` (block the onion and purge its stored pages) or `flag`
   (record the hit without blocking), managed from the Admin UI.
3. **Manual entries** — added directly from the Admin UI (address or hash).

Blocking an onion purges its stored pages, clears cached title/content-hash fields,
and stops it from being crawled or probed further. Removing a blocklist *source*
does not retroactively unblock onions it already blocked — unblocking, if needed, is
a manual admin action.

## Uptime tracking

Each onion is probed independently of crawling, on a schedule based on its current
status (`torsearch/monitor/schedule.py`):

| Status | Probe interval |
|---|---|
| `up`, `unknown`, or `down` for < 24h | every 2 hours |
| `down` for 1–7 days | every 12 hours |
| `down` for 7–30 days | daily |
| `down` for ≥ 30 days | weekly, and status becomes `dead` |

A probe that fails is retried once more on a different Tor instance — deterministically
chosen by excluding the one that just failed, not randomly — before being recorded as
down, so a single circuit hiccup doesn't flip an onion's status. Failures record an
**extended SOCKS error** code from the Tor control protocol when available (e.g.
descriptor not found, introduction/rendezvous failure, invalid client auth) alongside a
human-readable message and which Tor instance served the probe. Daily uptime rollups are
kept forever for the heatmap and reliability scoring; raw probe rows are pruned after
`PROBE_RETENTION_DAYS` days (default 90).

## Operations

```bash
# Follow crawler logs
docker compose logs -f crawler

# Open a psql shell
docker compose exec postgres psql -U torsearch

# Backup the database
docker compose exec postgres pg_dump -U torsearch torsearch > backup.sql

# Full reset (drops all data, including Tor state)
docker compose down -v

# Scale: raise crawl throughput, or add a 4th Tor instance
#   CRAWLER_CONCURRENCY=80 in .env
#   add a `tor4` service (copy the tor1 block) and extend TOR_INSTANCES accordingly
```

## Database tuning

Postgres settings live on the `postgres` service's `command` in `docker-compose.yml`, sized
for a 16 GB host shared with the crawler and Chromium: 2 GB of shared buffers, SSD costs
(`random_page_cost=1.1`), JIT off (compiling cost interactive queries up to half a second),
lz4 compression for new TOAST values and WAL, a larger WAL between checkpoints for the
crawler's writes, and `pg_prewarm`, which reloads the cached blocks after a restart so the
first searches don't read cold data. Scale `shared_buffers` (about 1/8 of RAM) and
`effective_cache_size` (about 1/2) with the host; `stop_grace_period` gives Postgres time to
write out its buffers on shutdown. The largest tables are vacuumed and analyzed after 1-2%
of their rows change rather than the default 20% (`007_query_performance.sql`), which keeps
their index-only scans and the home page's estimated counts current.

Pages that would otherwise scale with the whole index read summaries instead: onion-to-onion
link counts (`onion_links`, kept in step with `links` by triggers) for an onion's inbound
and outbound lists, and `entity_stats` for the Entities list. The home page shows planner
estimates (marked ≈) for tables over 100,000 rows.

`links`, a row per link between onions, is kept small (`009_compact_links.sql`): each row
stores the link's path on its target (`to_path`), since `to_onion_id` already names the
`http://<address>.onion` origin (https and non-default ports keep the whole URL), and the
table has no primary key, only an index on `from_page_id` for replacing a page's links.
The parser already keeps one link per URL.

## Content handling

The crawler is text-only: it accepts `text/html`, `application/xhtml+xml` and
`text/plain` responses and never downloads images or other media. Favicons are
hashed for mirror detection but their bytes are never stored. Raw HTML is stored
zstd-compressed (when `STORE_RAW_HTML=true`) purely for later re-extraction — it is
never rendered in the UI. Page text and titles are always HTML-escaped wherever they
are displayed. The screenshotter renders front pages of new sites, but only from their HTML
and same-onion stylesheets, with images, media, fonts, frames and JavaScript off. It never
downloads an image either, and its screenshots show layout and text only (see New onions). The operator is responsible for what they choose to index and for
configuring the blocklist to suit their own legal and ethical context.

## Development

```bash
# Run the test suite (in the screenshotter's image, so the renderer tests run against real Chromium)
docker compose --profile test run --rm test -q

# Run the end-to-end smoke test (brings the whole stack up against the live Tor network)
scripts/smoke.sh
```

Deliberate deviations from the original design spec:

- Plain server-rendered HTML forms instead of htmx.
- Migrations live in the Python package (`torsearch/migrations/`) rather than a
  separate directory.
- Near-duplicate detection uses a simhash Hamming-distance threshold of 6 bits
  instead of 3.
- The spec's search "first-seen" filter is provided as the `/onions` list sorted by
  first-seen instead of a search-page filter.
