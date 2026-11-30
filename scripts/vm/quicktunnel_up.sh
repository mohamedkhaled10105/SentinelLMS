#!/usr/bin/env bash
# Start SentinelLMS on the Ubuntu VM behind a Cloudflare *quick* tunnel (interim public URL until
# the real domain and named tunnel in Phase 10). Run as root from the deployment directory:
#
#     sudo bash scripts/vm/quicktunnel_up.sh
#
# The trycloudflare.com hostname is random and changes whenever the cloudflared container is
# recreated, so this script reads it from the tunnel log and hands it to Nginx and Django
# (ALLOWED_HOSTS, CSRF origin, e-mail links) through .env.
set -euo pipefail
cd "$(dirname "$0")/../.."

# Secrets: the directory is root-only on the host. Compose (without Swarm) bind-mounts each secret
# file as-is and the services run as different non-root users, so the files themselves must be
# readable inside their containers; the 0700 directory is what keeps other host users out.
# Phase 10: internal CA and server certificates for PostgreSQL and Redis TLS (kept if present).
[ -f secrets/tls/internal-ca.crt ] || python3 scripts/gen_secrets.py --origin
chown -R root:root secrets
chmod 700 secrets secrets/tls
find secrets -type f -exec chmod 644 {} +
chmod 600 secrets/tls/internal-ca.key   # the CA key is never mounted into a container

# Always a fresh quick tunnel: an old one expires (e.g. while the VM was suspended), and its
# hostname must not be reused. Only log lines written after this restart are read.
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose --profile quicktunnel up -d --force-recreate cloudflared
host=""
for _ in $(seq 1 45); do
    host=$(docker compose --profile quicktunnel logs --since "$started" cloudflared 2>&1 \
        | grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -1 | sed 's#^https://##' || true)
    [ -n "$host" ] && break
    sleep 2
done
[ -n "$host" ] || { echo "cloudflared did not report a tunnel hostname" >&2; exit 1; }

umask 077
cat > .env <<EOF
SENTINEL_HOSTNAME=$host
COMPOSE_PROFILES=quicktunnel
EOF

docker compose build web nginx postgres redis   # nginx: config rendered at build time for this hostname
docker compose up -d postgres redis
docker compose run --rm migrate
docker compose up -d
echo "SentinelLMS is live at https://$host"
