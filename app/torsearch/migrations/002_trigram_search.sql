-- Substring ("contains") search over page titles and bodies.
-- Both indexes live on snapshots so the title OR body match can use a BitmapOr.
SET LOCAL maintenance_work_mem = '512MB';
CREATE INDEX snapshots_title_trgm_idx ON snapshots USING gin (title gin_trgm_ops);
CREATE INDEX snapshots_body_trgm_idx ON snapshots USING gin (body_text gin_trgm_ops);
