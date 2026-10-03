-- links was a quarter of the database (100M+ rows), over half of it a primary key on
-- (from_page_id, to_url) larger than the table itself.
-- * The key only kept a page from linking one URL twice, which parse_html (one link per URL)
--   and store.replace_links already rule out. The DELETE of a page's links, its one reader,
--   uses a plain index on from_page_id, which stores each page id once.
-- * Every URL spelled out its target's origin, http://<to_onion_id's address>.onion. to_path
--   keeps the rest (store.link_path; the frontier puts the origin back), or the whole URL
--   when the link is https or on another port.
SET LOCAL maintenance_work_mem = '1GB';

-- Only the crawler and blocking (by cascade from pages) write links, and this needs no lock
-- but this one, so they wait out the rewrite (~15 minutes for 100M rows) without deadlocking.
LOCK TABLE links IN ACCESS EXCLUSIVE MODE;

ALTER TABLE links DROP CONSTRAINT links_pkey;
ALTER TABLE links RENAME COLUMN to_url TO to_path;
-- Rewrites the table (rebuilding links_to_onion_idx), leaving no dead space behind.
ALTER TABLE links ALTER COLUMN to_path TYPE text
  USING CASE WHEN to_path ~ '^http://[a-z2-7]{56}\.onion/' THEN substr(to_path, 70) ELSE to_path END;
CREATE INDEX links_from_page_idx ON links (from_page_id);

ANALYZE links;
