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
