-- Optional: fast substring search for the dashboard (requires the pg_trgm extension; CREATE EXTENSION may need a DBA).
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS ix_inc_user_trgm  ON incidents USING gin (lower(user_id) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS ix_inc_dest_trgm  ON incidents USING gin (lower(destination) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS ix_inc_rules_trgm ON incidents USING gin (lower(CAST(rules AS TEXT)) gin_trgm_ops);
