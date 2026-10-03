-- Nothing searches page titles by trigram ('contains' uses snapshots_title_trgm_idx), and
-- every page update had to maintain it. On its own because dropping it locks pages against
-- reads too, which 007_query_performance.sql would have held for minutes.
DROP INDEX pages_title_trgm_idx;
