#!/usr/bin/env bash
# Monthly restore test (proposal: "encrypted, tested restores"). Restores the latest snapshot into
# a scratch directory and a scratch database, checks it, then removes both. Live data is untouched.
set -euo pipefail
cd "$(dirname "$0")/../.."
export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-/mnt/sentinel-backup/restic}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/root/.config/sentinel/restic-password}"

target=$(mktemp -d /var/tmp/sentinel-restore.XXXXXX)
trap 'rm -rf "$target"; docker compose exec -T postgres dropdb -U postgres --if-exists restore_check >/dev/null 2>&1 || true' EXIT
chmod 700 "$target"

restic snapshots --tag nightly --latest 1
restic restore latest --tag nightly --target "$target"
dump=$(find "$target" -name sentinel.pgdump | head -1)
[ -n "$dump" ] || { echo "no database dump in the snapshot" >&2; exit 1; }

docker compose exec -T postgres dropdb -U postgres --if-exists restore_check
docker compose exec -T postgres createdb -U postgres restore_check
docker compose exec -T postgres pg_restore -U postgres -d restore_check --no-owner --exit-on-error < "$dump"
counts=$(docker compose exec -T postgres psql -U postgres -d restore_check -tAc \
    "SELECT (SELECT count(*) FROM users) || ' users, ' || (SELECT count(*) FROM grades) || ' grades, ' || (SELECT count(*) FROM audit_log) || ' audit rows'")
live=$(docker compose exec -T postgres psql -U postgres -d sentinel -tAc "SELECT count(*) FROM audit_log")
files=$(find "$target" -path '*filestore*' -type f | wc -l)
echo "restored: $counts; $files files in the file store (live audit rows now: $live)"
echo "restore test ok $(date -u +%FT%TZ)"
