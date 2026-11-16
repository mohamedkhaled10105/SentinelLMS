#!/bin/sh
# Runs once, on first start of an empty data volume, as the postgres superuser.
# Least-privilege roles (proposal 5.3):
#   lms_migrate  owns the database and schema; runs migrations (DDL). Never used by the web app.
#   lms_app      DML only, no DDL; audit_log is made insert-only in its migration (Phase 1).
#   lms_readonly SELECT only, for reports.
set -eu
secret() { tr -d '\r\n' < "/run/secrets/$1"; }  # tolerate CRLF files created on Windows
MIGRATE_PW="$(secret db_migrate_password)"
APP_PW="$(secret db_app_password)"
RO_PW="$(secret db_readonly_password)"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v migrate_pw="$MIGRATE_PW" -v app_pw="$APP_PW" -v ro_pw="$RO_PW" <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE lms_migrate LOGIN PASSWORD :'migrate_pw' NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT;
CREATE ROLE lms_app     LOGIN PASSWORD :'app_pw'     NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT CONNECTION LIMIT 40;
CREATE ROLE lms_readonly LOGIN PASSWORD :'ro_pw'     NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT CONNECTION LIMIT 5;
CREATE DATABASE sentinel OWNER lms_migrate;
REVOKE ALL ON DATABASE sentinel FROM PUBLIC;
GRANT CONNECT ON DATABASE sentinel TO lms_app, lms_readonly;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname sentinel <<'SQL'
-- PostgreSQL 15+: the public schema belongs to the database owner (lms_migrate).
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lms_app, lms_readonly;
-- Every table lms_migrate creates is automatically usable by the app and reporting roles.
ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO lms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO lms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
  GRANT SELECT ON TABLES TO lms_readonly;
SQL
echo "SentinelLMS roles created: lms_migrate, lms_app, lms_readonly"
