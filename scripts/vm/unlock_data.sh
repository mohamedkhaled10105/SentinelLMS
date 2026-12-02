#!/usr/bin/env bash
# After a VM reboot: unlock the encrypted data disk (asks for the LUKS passphrase), mount it, and
# start SentinelLMS again. Until this runs, the database and file store are unavailable (fail closed).
#
#     sudo bash scripts/vm/unlock_data.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
cd "$(dirname "$0")/../.."
# Correct time first: MFA codes (TOTP) are refused when the clock is off. In the Dec 2026 rehearsal the
# time-sync service did not start during a slow boot and the clock was 10 minutes behind (risk R100).
timedatectl set-ntp true
systemctl start systemd-timesyncd
for _ in $(seq 1 30); do
    [ "$(timedatectl show -p NTPSynchronized --value)" = yes ] && break
    sleep 2
done
echo "Clock synchronised: $(timedatectl show -p NTPSynchronized --value) ($(date -u '+%H:%M:%S UTC'))"

[ -e /dev/mapper/sentinel-data ] || cryptsetup open /dev/sdb sentinel-data
mountpoint -q /srv/data || mount /srv/data
# On a slow boot the web container can miss its health-check deadline; do not stop here, because
# quicktunnel_up.sh (run next) starts everything again once the machine has settled.
if docker compose up -d; then
    echo "Data disk unlocked and SentinelLMS started."
else
    echo "Data disk unlocked; some services are still starting (quicktunnel_up.sh will finish the job)."
fi
