#!/usr/bin/env bash
# Phase 12: host hardening for the SentinelLMS VM (Ubuntu 24.04), towards CIS Level 1 and a Lynis
# hardening index of 80+ (proposal Section 5.4). Idempotent: safe to run again.
#
#     sudo bash scripts/vm/harden.sh
#
# What it does (each block is commented): packages, SSH, kernel, firewall (UFW), Fail2ban,
# auditd, AIDE, host malware scans through the clamav container, Docker daemon defaults,
# unattended security updates, banners and account defaults, and the nightly timers.
# It does NOT remove the temporary passwordless sudo rule: that is the very last step, after the
# final deployment (scripts/vm/finalise_sudo.sh).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
cd "$(dirname "$0")/../.."
REPO=$(pwd)
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
apt-get update -qq
# Pending security updates first (Lynis warning PKGS-7392 in the before-audit).
apt-get -y -qq -o Dpkg::Options::=--force-confold upgrade >/dev/null
apt-get install -y -qq ufw fail2ban auditd audispd-plugins aide aide-common clamdscan lynis restic \
    libpam-pwquality unattended-upgrades apparmor-utils cryptsetup >/dev/null
# Only needed for the VirtualBox shared backup folder; not fatal if the package is unavailable.
apt-get install -y -qq virtualbox-guest-utils >/dev/null || echo "virtualbox-guest-utils not available"

echo "== SSH"
install -m 0644 infra/vm/ssh/10-sentinel.conf /etc/ssh/sshd_config.d/10-sentinel.conf
cat > /etc/issue.net <<'EOF'
Authorized access only. Unauthorized access to this SentinelLMS administration host of Simpsons
University is prohibited. All activity is logged and monitored; misuse is reported.
EOF
cp /etc/issue.net /etc/issue
sshd -t
systemctl reload ssh

echo "== kernel"
install -m 0644 infra/vm/sysctl/90-sentinel.conf /etc/sysctl.d/90-sentinel.conf
sysctl -q --system
cat > /etc/modprobe.d/90-sentinel.conf <<'EOF'
# Unused filesystems and protocols (CIS 1.1.1, 3.2)
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install jffs2 /bin/false
install udf /bin/false
install usb-storage /bin/false
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
EOF
cat > /etc/security/limits.d/90-sentinel.conf <<'EOF'
* hard core 0
EOF

echo "== accounts"
sed -i 's/^UMASK.*/UMASK\t\t027/' /etc/login.defs
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/; s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t1/; s/^PASS_WARN_AGE.*/PASS_WARN_AGE\t14/' /etc/login.defs
grep -q '^SHA_CRYPT_MIN_ROUNDS' /etc/login.defs || echo 'SHA_CRYPT_MIN_ROUNDS 500000' >> /etc/login.defs
cat > /etc/security/pwquality.conf <<'EOF'
minlen = 12
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
dictcheck = 1
enforcing = 1
EOF

echo "== time: keep the clock synchronised (NTP via systemd-timesyncd)"
# MFA codes (TOTP) and log timestamps depend on correct time. Found 1 Dec 2026: with NTP off, the
# clock fell ~100 s behind after the VM was saved and resumed, and every 6-digit code was refused.
timedatectl set-ntp true
systemctl restart systemd-timesyncd

echo "== firewall (UFW): deny inbound except SSH from the VirtualBox NAT"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed        # Docker manages its own forwarding chains; containers publish nothing publicly
ufw allow in proto tcp from 10.0.2.0/24 to any port 22 comment 'SSH via VirtualBox NAT (laptop 127.0.0.1:2222); Fail2ban bans guessing'
ufw logging low
ufw --force enable

echo "== Fail2ban (SSH)"
install -m 0644 infra/vm/fail2ban/sentinel.local /etc/fail2ban/jail.d/sentinel.local
systemctl enable --now fail2ban
systemctl restart fail2ban

echo "== CrowdSec (behaviour detection + community blocklist; SSH and system logs)"
# Ubuntu's own packages: no third-party repository. The web tier is covered by Cloudflare, ModSecurity,
# Nginx rate limits and the application's lockout; CrowdSec complements Fail2ban on the host.
apt-get install -y -qq crowdsec crowdsec-firewall-bouncer >/dev/null
cscli collections install crowdsecurity/linux crowdsecurity/sshd >/dev/null 2>&1 || true
systemctl enable --now crowdsec crowdsec-firewall-bouncer >/dev/null 2>&1
systemctl restart crowdsec crowdsec-firewall-bouncer

echo "== auditd"
install -m 0640 infra/vm/audit/90-sentinel.rules /etc/audit/rules.d/90-sentinel.rules
augenrules --load
systemctl enable --now auditd

echo "== Docker daemon defaults"
mkdir -p /etc/docker
cat > /tmp/sentinel-daemon.json <<'EOF'
{
  "icc": false,
  "no-new-privileges": true,
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "5" }
}
EOF
# Restart Docker only when its settings change (a restart also gives the quick tunnel a new address).
if ! cmp -s /tmp/sentinel-daemon.json /etc/docker/daemon.json; then
    install -m 0644 /tmp/sentinel-daemon.json /etc/docker/daemon.json
    systemctl restart docker
fi
rm -f /tmp/sentinel-daemon.json

echo "== host malware scans through the clamav container"
mkdir -p /etc/sentinel /var/log/sentinel
chmod 0750 /var/log/sentinel
install -m 0644 infra/vm/clamav/clamd-remote.conf /etc/sentinel/clamd-remote.conf

echo "== unattended security updates"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

echo "== AIDE (file integrity; first database takes a few minutes)"
install -m 0644 infra/vm/aide/90-sentinel /etc/aide/aide.conf.d/90-sentinel
# Ubuntu runs AIDE as the unprivileged _aide user: its log folder must belong to it (group adm so
# the log collector can read the reports).
install -d -o _aide -g adm -m 2750 /var/log/aide
chown -R _aide:adm /var/log/aide
if [ ! -f /var/lib/aide/aide.db ]; then
    aideinit -y -f
fi
systemctl enable --now dailyaidecheck.timer 2>/dev/null || true

echo "== timers (log export, backup, restore test, malware scan)"
install -m 0644 infra/vm/systemd/sentinel-*.service infra/vm/systemd/sentinel-*.timer /etc/systemd/system/
systemctl daemon-reload
for t in sentinel-logexport sentinel-clamscan; do systemctl enable --now "$t.timer"; done
# Backup and restore timers are enabled by setup_backups.sh once the backup target is mounted.

cat > /etc/logrotate.d/sentinel <<'EOF'
/var/log/sentinel/*.log {
    weekly
    rotate 26
    compress
    missingok
    notifempty
    create 0640 root adm
}
EOF

echo "== Lynis follow-ups (accounting, package integrity, mail banner, Fail2ban local file)"
apt-get install -y -qq libpam-tmpdir debsums apt-show-versions apt-listchanges sysstat acct >/dev/null
sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
systemctl enable --now sysstat acct >/dev/null 2>&1 || true
if command -v postconf >/dev/null; then
    # Local mail only (system notices): listen on loopback, no product banner, no VRFY.
    postconf -e 'inet_interfaces = loopback-only' 'smtpd_banner = $myhostname ESMTP' 'disable_vrfy_command = yes'
    systemctl restart postfix >/dev/null 2>&1 || true
fi
[ -f /etc/fail2ban/jail.local ] || cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
systemctl restart fail2ban

echo "Hardening applied. Next: run lynis audit system for the after-report."
