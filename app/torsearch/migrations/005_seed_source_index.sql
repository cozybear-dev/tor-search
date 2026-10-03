-- The admin page's per-source yield only reads seed-source rows, a sliver of onion_sources
-- next to the crawl:/markup:/redirect: provenance the crawler records for every link it
-- follows. The predicate must match the one _SEED_YIELD in torsearch/web/queries.py filters on.
CREATE INDEX onion_sources_seed_idx ON onion_sources (source)
  WHERE NOT (source LIKE 'crawl:%' OR source LIKE 'markup:%' OR source LIKE 'redirect:%');
