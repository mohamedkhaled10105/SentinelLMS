#!/usr/bin/env bash
# Nightly encrypted backup (proposal Section 4: "restic (AES-256) + pg_dump", retention 7 daily,
# 4 weekly, 6 monthly). Runs from sentinel-backup.timer. The repository lives OFF the VM (the
# laptop's backup folder through a VirtualBox shared folder, or a USB drive), and restic encrypts
# everything before it leaves the VM.
set -euo pipefail
cd "$(dirname "$0")/../.."
export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-/mnt/sentinel-backup/restic}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/root/.config/sentinel/restic-password}"
mountpoint -q /srv/data || { echo "data disk not unlocked: nothing to back up" >&2; exit 1; }
# The repository must be OFF the VM: refuse to write it to the VM's own disk by mistake.
mountpoint -q /mnt/sentinel-backup || mount /mnt/sentinel-backup || { echo "backup target not mounted" >&2; exit 1; }

stage=$(mktemp -d /var/tmp/sentinel-backup.XXXXXX)
trap 'rm -rf "$stage"' EXIT
chmod 700 "$stage"

# Consistent database dump (custom format) taken inside the PostgreSQL container.
docker compose exec -T postgres pg_dump -U postgres -Fc sentinel > "$stage/sentinel.pgdump"
[ -s "$stage/sentinel.pgdump" ] || { echo "empty database dump" >&2; exit 1; }

restic backup --tag nightly --host sentinellms-vm \
    "$stage/sentinel.pgdump" /srv/data/filestore /srv/data/logexports \
    /opt/sentinellms/secrets /opt/sentinellms/.env
restic forget --tag nightly --prune --keep-daily 7 --keep-weekly 4 --keep-monthly 6
restic check --read-data-subset=5%
echo "backup ok $(date -u +%FT%TZ)"
