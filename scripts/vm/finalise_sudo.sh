#!/usr/bin/env bash
# Final hardening step (Phase 12/13): remove the temporary passwordless sudo rule that the automated
# setup used. Afterwards every administrative command asks for the administrator's own password
# (CIS 5.2, proposal 5.4). Run it LAST, after the final deployment and scans.
#
#     sudo bash scripts/vm/finalise_sudo.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
ADMIN=mohamed
RULE=/etc/sudoers.d/90-sentinel-setup

# Safety checks first: never lock the only administrator out.
passwd -S "$ADMIN" | awk '{print $2}' | grep -qx P || { echo "$ADMIN has no usable password: run 'sudo passwd $ADMIN' first." >&2; exit 1; }
id -nG "$ADMIN" | tr ' ' '\n' | grep -qx sudo || { echo "$ADMIN is not in the sudo group." >&2; exit 1; }

if [ -f "$RULE" ]; then
    rm -f "$RULE"
    echo "Removed $RULE."
else
    echo "$RULE is already gone."
fi
visudo -c >/dev/null && echo "sudoers syntax OK."
if grep -rqs NOPASSWD /etc/sudoers /etc/sudoers.d/; then
    echo "WARNING: another NOPASSWD rule remains:" >&2
    grep -rs NOPASSWD /etc/sudoers /etc/sudoers.d/ >&2
    exit 1
fi
echo "Passwordless sudo is gone: administrative commands now ask for $ADMIN's password."
