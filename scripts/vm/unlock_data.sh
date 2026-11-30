#!/usr/bin/env bash
# After a VM reboot: unlock the encrypted data disk (asks for the LUKS passphrase), mount it, and
# start SentinelLMS again. Until this runs, the database and file store are unavailable (fail closed).
#
#     sudo bash scripts/vm/unlock_data.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
cd "$(dirname "$0")/../.."
[ -e /dev/mapper/sentinel-data ] || cryptsetup open /dev/sdb sentinel-data
mountpoint -q /srv/data || mount /srv/data
docker compose up -d
echo "Data disk unlocked and SentinelLMS started."
