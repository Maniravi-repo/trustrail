-- Creates a dedicated least-privilege runtime role without SUPERUSER or BYPASSRLS
-- so PostgreSQL FORCE ROW LEVEL SECURITY policies are genuinely enforced (F-05).
-- Local/sandbox password only; production deployments MUST provision credentials via Secret Manager.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustrail_app') THEN
    CREATE ROLE trustrail_app LOGIN PASSWORD 'trustrail_app_local_only' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  ELSE
    ALTER ROLE trustrail_app WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END
$$;

GRANT CONNECT ON DATABASE trustrail TO trustrail_app;
GRANT USAGE ON SCHEMA public TO trustrail_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO trustrail_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trustrail_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO trustrail_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO trustrail_app;
