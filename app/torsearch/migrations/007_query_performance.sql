-- Web UI reads that grew with the whole index (and timed out once it was large).
SET LOCAL maintenance_work_mem = '512MB';
SET LOCAL work_mem = '256MB';  -- the link counts' aggregate

-- Every table the crawler also writes is locked before anything else happens: taken
-- halfway through, a lock can deadlock with a crawler transaction holding it and waiting on
-- one already taken here (db.migrate retries a migration that loses a deadlock).
LOCK TABLE onions IN SHARE ROW EXCLUSIVE MODE;  -- foreign keys to it, an index
LOCK TABLE snapshots IN SHARE MODE;             -- an index
LOCK TABLE links IN SHARE ROW EXCLUSIVE MODE;   -- triggers; no link may change while counted
LOCK TABLE entity_sightings IN SHARE MODE;      -- an index, the entity summary

-- How many links one onion's pages have to another. The onion page's inbound and outbound
-- lists read these instead of aggregating links (100M+ rows): a popular onion's inbound
-- links alone took seconds to group by linking onion. Kept in step with links by the
-- triggers below, except when a page is deleted (links cascade after the page is gone, so
-- its onion is unknown): store.block_onion, the only place pages are deleted, clears the
-- blocked onion's outbound rows itself. A pair whose links are all gone stays at n = 0
-- (a recrawl deletes and re-adds a page's links); readers skip those.
CREATE TABLE onion_links (
  to_onion_id bigint NOT NULL,
  from_onion_id bigint NOT NULL,
  n integer NOT NULL
) WITH (fillfactor = 70);  -- room for in-place (HOT) updates of n

-- Keys and indexes are added after the counts, so the ~8M pairs of a large index are
-- checked and indexed in bulk.
INSERT INTO onion_links(to_onion_id, from_onion_id, n)
SELECT l.to_onion_id, p.onion_id, count(*) FROM links l JOIN pages p ON p.id = l.from_page_id GROUP BY 1, 2;
ALTER TABLE onion_links
  ADD PRIMARY KEY (to_onion_id, from_onion_id),
  ADD FOREIGN KEY (to_onion_id) REFERENCES onions(id) ON DELETE CASCADE,
  ADD FOREIGN KEY (from_onion_id) REFERENCES onions(id) ON DELETE CASCADE;
CREATE INDEX onion_links_from_idx ON onion_links (from_onion_id);

CREATE FUNCTION onion_links_add() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO onion_links(to_onion_id, from_onion_id, n)
  SELECT l.to_onion_id, p.onion_id, count(*) FROM added l JOIN pages p ON p.id = l.from_page_id
  GROUP BY 1, 2 ORDER BY 1, 2
  ON CONFLICT (to_onion_id, from_onion_id) DO UPDATE SET n = onion_links.n + EXCLUDED.n;
  RETURN NULL;
END $$;

CREATE FUNCTION onion_links_remove() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE onion_links o SET n = o.n - g.n
  FROM (SELECT l.to_onion_id, p.onion_id, count(*) AS n FROM removed l JOIN pages p ON p.id = l.from_page_id
        GROUP BY 1, 2 ORDER BY 1, 2) g
  WHERE o.to_onion_id = g.to_onion_id AND o.from_onion_id = g.onion_id;
  RETURN NULL;
END $$;

CREATE TRIGGER links_count_added AFTER INSERT ON links
  REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION onion_links_add();
CREATE TRIGGER links_count_removed AFTER DELETE ON links
  REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION onion_links_remove();

-- The Entities list, ranked by the onions an entity was seen on: aggregating every sighting
-- per request took seconds (tens of seconds from a cold cache) and grows with the index.
-- Refreshed by the monitor every ENTITY_STATS_INTERVAL (torsearch/monitor/main.py); the
-- entity and onion pages still count sightings directly.
CREATE MATERIALIZED VIEW entity_stats AS
SELECT e.id, e.kind, count(DISTINCT es.onion_id) AS onions, max(es.last_seen) AS last_seen,
       (array_agg(es.meta->>'name' ORDER BY es.last_seen DESC) FILTER (WHERE es.meta ? 'name'))[1] AS name
FROM entities e JOIN entity_sightings es ON es.entity_id = e.id
GROUP BY e.id;
CREATE UNIQUE INDEX entity_stats_id_idx ON entity_stats (id);  -- REFRESH ... CONCURRENTLY needs it
CREATE INDEX entity_stats_rank_idx ON entity_stats (onions DESC, last_seen DESC);
CREATE INDEX entity_stats_kind_rank_idx ON entity_stats (kind, onions DESC, last_seen DESC);

-- Word search walks onions best first (queries._SEARCH_TIERS); this is that order.
CREATE INDEX onions_rank_idx ON onions ((status = 'up'), reliability) WHERE NOT blocked;

-- Deleting a page cascades to its sightings, found by scanning all of them without this;
-- the search's entity filter looks sightings up by page too.
CREATE INDEX entity_sightings_page_idx ON entity_sightings (page_id);

-- The search's language filter reads each match's snapshot language from this index alone.
CREATE INDEX snapshots_lang_idx ON snapshots (id) INCLUDE (lang);

-- At the default 20% of a table, the largest tables went days between vacuums, and their
-- index-only scans (counts, the language filter above) fell back to the heap meanwhile.
ALTER TABLE links SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_insert_scale_factor = 0.01,
                       autovacuum_analyze_scale_factor = 0.01);
ALTER TABLE onion_sources SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02,
                               autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE pages SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02,
                       autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE snapshots SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02,
                           autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE entity_sightings SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02,
                                  autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE probes SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02,
                        autovacuum_analyze_scale_factor = 0.02);

ANALYZE onion_links;
ANALYZE entity_stats;
