#!/usr/bin/env bash
# Phase 12: move the volumes that hold personal data onto the LUKS-encrypted /srv/data and bind
# them there from compose.override.yaml. Run once, after setup_data_disk.sh.
#
#     sudo bash scripts/vm/move_volumes_to_data_disk.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
cd "$(dirname "$0")/../.."
mountpoint -q /srv/data || { echo "/srv/data is not mounted: run setup_data_disk.sh first." >&2; exit 1; }

VOLUMES="pgdata filestore logexports lokidata"
docker compose down
for v in $VOLUMES; do
    src="/var/lib/docker/volumes/sentinellms_${v}/_data"
    dst="/srv/data/${v}"
    if [ -d "$dst" ] && [ -n "$(ls -A "$dst" 2>/dev/null)" ]; then
        echo "keep   $dst (already populated)"
        continue
    fi
    mkdir -p "$dst"
    if [ -d "$src" ]; then
        cp -a "$src/." "$dst/"
        chown --reference="$src" "$dst"
        chmod --reference="$src" "$dst"
        echo "copied $src -> $dst"
    fi
done

install -m 0644 infra/vm/compose.override.yaml compose.override.yaml
for v in $VOLUMES; do
    docker volume rm "sentinellms_${v}" >/dev/null 2>&1 || true   # re-created as binds to /srv/data
done
docker compose up -d
docker compose ps --format '{{.Name}} {{.Status}}'
