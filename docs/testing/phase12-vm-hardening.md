# Phase 12 verification evidence: VM hardening, encryption at rest, backups (30 November 2026)

Proposal references:

- **Section 4:** Ubuntu 24.04 VM; UFW, CrowdSec, Fail2ban; restic + pg_dump backups.
- **Section 5.4:**
  - CIS Ubuntu 24.04 Level 1, verified with Lynis (target index 80+, with before and after reports);
  - SSH: root login and passwords disabled, MaxAuthTries 3;
  - auditd for privileged commands, daily AIDE and ClamAV;
  - LUKS on the data disk.
- **Section 5.6:** Heads of Department review access every quarter.

Every setting is a file in the repository: `infra/vm/` (configuration) and `scripts/vm/` (scripts).
`harden.sh` is idempotent, so it can be run again on a rebuilt VM.

## Result: Lynis hardening index 60 → 86 (target 80+)

| | Before | After |
|---|---|---|
| Hardening index | **60** | **86** |
| Warnings | 1 (pending security updates) | **0** |
| Suggestions | 48 | 22 |

The full reports are in `docs/evidence/phase12/lynis-before.dat.txt` and `lynis-after.dat.txt`.

**Suggestions left on purpose (justified in the report):**

| Suggestion | Why not |
|---|---|
| GRUB password | The headless VM's console is reachable only from the laptop's VirtualBox, which is protected by the Windows login and BitLocker-class host security |
| Separate `/home`, `/tmp`, `/var` partitions | Would need reinstalling; the personal data already sits on its own encrypted disk |
| `AllowTcpForwarding` | Kept as `local`: it is how Grafana is reached through the SSH tunnel |
| External log host | Logs go to Loki on a separate network, and the nightly hashed export leaves the VM through the backups |

## What was hardened

| Area | Configuration | Check (`docs/evidence/phase12/vm-checks.txt`) |
|---|---|---|
| Updates | Pending security updates installed; unattended security upgrades enabled | Lynis warning PKGS-7392 gone |
| SSH | Key only (`AuthenticationMethods publickey`), no root or password login, `MaxAuthTries 3`, `AllowUsers mohamed`, no X11 or agent forwarding, local forwarding only, verbose logging, legal banner | `sshd -T` output |
| Firewall | UFW: deny inbound and routed by default; only SSH from the VirtualBox NAT. The VM publishes nothing else (Grafana is on loopback; the site leaves through the outbound tunnel) | `ufw status verbose` |
| Brute force | Fail2ban (SSH jail, banning via UFW) and CrowdSec, Ubuntu packages: Linux and SSH scenarios plus the community blocklist, enforced by the firewall bouncer | Fail2ban jail status; CrowdSec bouncer validated |
| Kernel | `kptr_restrict`, `dmesg_restrict`, no unprivileged BPF, ptrace scope, no redirects or source routing, martian logging, SYN cookies; unused filesystems, protocols and USB storage disabled; no core dumps | `sysctl` samples |
| Accounts | Your own password set (`sudo passwd`); `pwquality` (12+ characters, all classes); UMASK 027; password ageing; SHA-512 rounds | n/a |
| Audit | auditd rules for sudo, su, passwd, docker and cryptsetup; identity files and sudoers; SSH configuration and keys; the deployment, `.env` and secrets; time and kernel modules; the firewall | `auditctl -l` (rules loaded) |
| File integrity | AIDE with SHA-512, daily check (`dailyaidecheck.timer`); Docker storage, logs and the data disk excluded (covered by other controls) | AIDE database present |
| Malware | Daily host scan of `/home`, `/opt/sentinellms`, `/etc`, `/tmp` and `/var/tmp` (`sentinel-clamscan.timer`), streamed to the clamd already running in the ClamAV container, so no second 1 GB signature database | timer listed |
| Docker | `no-new-privileges` by default, `live-restore`, no userland proxy, inter-container communication off on the default bridge, log rotation | `daemon.json` |
| Accounting | sysstat and process accounting; debsums and apt-show-versions for package integrity | Lynis |
| Mail | Local Postfix on loopback only, banner without product name, no `VRFY` | Lynis warning MAIL-8818 gone |

## Encryption at rest: LUKS2 data disk

- **Set-up.** The 20 GB data disk was encrypted by the student with `scripts/vm/setup_data_disk.sh`, typing the passphrase themself (nobody else saw it). Settings: LUKS2, `aes-xts-plain64`, 512-bit key, Argon2id key derivation.
- **Mount.** Mounted at `/srv/data` with `nodev,nosuid,noexec`.
- **What moved onto it.** `move_volumes_to_data_disk.sh` moved the **PostgreSQL data, the file store, the log exports and Loki** there. The Docker volumes are now bind mounts to `/srv/data/...` (`compose.override.yaml`). The audit chain verified after the move.
- **After a reboot.** The disk is **not** unlocked automatically (`noauto`), so the stack fails closed until an administrator runs `scripts/vm/unlock_data.sh` and types the passphrase.

## Backups: restic + pg_dump, with a tested restore

- **Nightly run (02:30)** (`sentinel-backup.timer`):
  - a `pg_dump -Fc` taken inside the database container;
  - the file store, the log exports, the secrets and `.env`;
  - all backed up with **restic** (AES-256, authenticated), keeping 7 daily, 4 weekly and 6 monthly snapshots;
  - then `restic check`.
- **Where the repository lives: off the VM.** It is in the laptop's `C:\Users\hp\SentinelLMS-backups`, through a VirtualBox shared folder, and holds encrypted data only.
  - The repository password is on the VM (root, 0600), with a copy in the laptop's git-ignored `secrets/`, so a lost VM can still be restored.
  - The script refuses to run if the target is not mounted.
- **Monthly restore test (01st, 04:00)** (`sentinel-restore-test.timer`): restores the latest snapshot into a scratch folder and a scratch database, counts rows, then deletes both.
- **First live run:**

| Step | Result |
|---|---|
| Backup | Snapshot of the dump, file store, exports, secrets and `.env`; `restic check`: no errors |
| Restore test | Restored 11 users and 12 audit rows, equal to the live database; scratch copies removed |

- **Deviation from the proposal ("two external drives"):** the repository is on the laptop's own disk until USB drives are available. It is still off the VM and encrypted, but not on a separate device. `RESTIC_REPOSITORY` points the same scripts at a USB drive.

## Log sources added to Loki (proposal 5.7)

Alloy now also reads the VM's `auth.log`, `audit.log`, `ufw.log`, `fail2ban.log`, AIDE reports and the
backup, restore and scan logs. It does this as root in the `adm` group, read-only, with all
capabilities dropped. Loki labels seen on the VM: `auditd`, `auth`, `backup`, `fail2ban`,
`restore_test`. The Phase 11 AIDE alert is now connected to a real source.

## Quarterly access review (proposal 5.6)

- **What the Head of Department does.** On *Access → Quarterly access review*, they see every
  Lecturer/TA grant in their department (person, offering, when granted, last sign-in) and mark each one
  **Still needed** or **Revoke** (a reason is required).
- **Completing the review.** It can only be completed when every grant has been decided. Each decision
  and the completion are audit entries, so the audit log is the review record. The home page shows
  "due" when more than 90 days have passed.
- **Tests:** 3, in `rbac/tests/test_access_review.py`:
  - only their own department;
  - other roles refused;
  - no completion until every grant is decided;
  - a reason required to revoke;
  - grants of another department cannot be touched.

## Deployment fixes found on the VM

| Problem | Fix |
|---|---|
| The quick tunnel expired while the VM was suspended, and the deploy reused the old address | `quicktunnel_up.sh` always starts a fresh tunnel and reads only new log lines |
| A Docker daemon restart gave the tunnel a new address | `harden.sh` restarts Docker only when `daemon.json` changes; `live-restore` keeps containers running across daemon restarts |
| `beat` showed "unhealthy": it inherited the web health check | Its own check: the schedule file must be updated every 10 minutes |
| AIDE could not write its log (Ubuntu runs it as `_aide`) | Log folder owned by `_aide:adm` |
| Alloy could not create its data folder with all capabilities dropped | Storage at `/alloy-data` on a fresh volume (Phase 11) |

## Still to do (final step, Thursday)

The temporary passwordless sudo rule (`/etc/sudoers.d/90-sentinel-setup`) is removed **after** the
final redeployment and the Phase 13 scans, because every later administrative step then needs the
student's password. The student's own password is already set.
