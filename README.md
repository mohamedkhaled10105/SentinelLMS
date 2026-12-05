# SentinelLMS

A secure learning management system for Simpsons University, built for the KH6000CMD Security coursework.
Django 5.2 LTS · PostgreSQL 16 · Redis 7 · Celery · Nginx + ModSecurity (OWASP CRS 4) · Docker Compose · Cloudflare Tunnel.

The design and every commitment are in [docs/proposal](docs/proposal/SentinelLMS_Milestone1_Proposal.docx).

## Layout

| Path | What |
|---|---|
| `src/` | Django project (`sentinel/`) and the 11 apps + `core/` |
| `requirements/` | `*.in` inputs and hash-pinned `*.txt` lock files |
| `docker/` | Dockerfile and configuration for Nginx/ModSecurity, PostgreSQL, Redis |
| `compose.yaml` | Production stack (edge / app / data / mon networks) |
| `compose.dev.yaml` | Local development override |
| `security/` | Semgrep rules and scanner configuration |
| `scripts/` | Secret generation and helpers |
| `infra/` | VM, backup and Windows host hardening (Phases 10-12) |
| `docs/` | Proposal, risk register, compliance documents, test reports, evidence |

## Local development (Windows + Docker Desktop)

Docker Desktop is capped at 3 GB by `%UserProfile%\.wslconfig`. Never run it while the VirtualBox VM is running.

1. Generate secrets and a self-signed development certificate (Git Bash):

   ```bash
   python scripts/gen_secrets.py
   ```

2. Build and start the stack:

   ```bash
   docker compose -f compose.yaml -f compose.dev.yaml up -d --build
   ```

3. Apply migrations (runs as the `lms_migrate` role, the only one with DDL rights):

   ```bash
   docker compose -f compose.yaml -f compose.dev.yaml run --rm migrate
   ```

4. Open <https://localhost:8443> (accept the self-signed certificate). Outgoing e-mail is caught by Mailpit at <http://localhost:8025>.

Run the tests against the real PostgreSQL:

```bash
docker compose -f compose.yaml -f compose.dev.yaml --profile test run --rm test
```

ClamAV needs about 1.2 GB of RAM, so in development it only starts with `--profile scan`.

## Accounts and sign-in

Create an account (it starts without a password) and e-mail a single-use 30-minute activation
link; in development the e-mail appears in Mailpit at <http://localhost:8025>:

```bash
docker compose -f compose.yaml -f compose.dev.yaml exec web python manage.py invite_user S2026001 --email student@example.edu --name "Test Student"
```

The first sign-in then asks for two-step verification (scan the QR code with Google or Microsoft
Authenticator) and the privacy notice. Five wrong passwords lock the account for 15 minutes.

## Roles and permissions

The 15 roles of the proposal (Section 2) are seeded by a migration from `src/rbac/catalogue.py`.
Create the first System Administrator from the command line (nobody exists yet to grant it):

```bash
docker compose -f compose.yaml -f compose.dev.yaml exec web python manage.py grant_role S2026001 sysadmin --reason "First administrator"
```

They must sign in with MFA and read the security-awareness page (`/access/awareness/`) before the
role becomes active. All other roles are granted on `/access/roles/`, under separation-of-duties rules.

## Database, encryption and audit log

- 38 tables (the 36 of proposal Section 3, plus the breach register and exam timetables) with
  random UUID keys. National ID, phone and MFA secrets are
  encrypted with Fernet before they reach PostgreSQL; the keys are in `secrets/fernet_keys`
  (newest first) and `secrets/blind_index_key`.
- `audit_log` is append-only and hash-chained by a database trigger. Check the chain (also runs
  daily at 02:15 UTC through the `beat` service):

  ```bash
  docker compose -f compose.yaml -f compose.dev.yaml exec web python manage.py verify_audit_chain
  ```

- Rotate the encryption key: put a new key on the first line of `secrets/fernet_keys`, keep the
  old one below it, restart `web` and `worker`, then run
  `python manage.py rotate_encryption_keys` and finally remove the old key.

## Production VM (Ubuntu 24.04, VirtualBox)

The stack runs from `/opt/sentinellms` on the VM (SSH: `ssh -i ~/.ssh/sentinellms_vm -p 2222
mohamed@127.0.0.1`). Docker Engine comes from Docker's own apt repository; the admin user is *not* in
the `docker` group (that group is root-equivalent), so every Docker command uses `sudo`.

- Copy the code: `git archive` of the tracked files, unpacked into `/opt/sentinellms` (never the
  laptop's `secrets/`).
- Secrets are generated on the VM itself: `sudo python3 scripts/gen_secrets.py --origin`.
- Until the real domain (Phase 10) the site is published through a Cloudflare quick tunnel:
  `sudo bash scripts/vm/quicktunnel_up.sh` starts everything, migrates, and prints the
  `https://<words>.trycloudflare.com` address (it changes whenever `cloudflared` is recreated).
- VirtualBox runs on Windows Hyper-V here (Docker Desktop/WSL2 keep it on), so the VM needs
  `--paravirt-provider=hyperv`. Never run Docker Desktop and the VM together on the 8 GB laptop.

- Grafana (Phase 11) listens only on the VM's loopback. Open it through the SSH tunnel:
  `ssh -i ~/.ssh/sentinellms_vm -p 2222 -L 3000:127.0.0.1:3000 mohamed@127.0.0.1`, then
  http://localhost:3000 (user `sentinel-admin`, password in the VM's `secrets/grafana_admin_password`).
  Alert rules are generated by `python scripts/gen_grafana.py`; the runbook is
  `docs/report/incident-response.md`.

Phase 10 closed database and Redis TLS (internal CA, `verify-full`) and made Nginx read-only. Still open
until the real domain: the verified Cloudflare Origin CA certificate and outgoing e-mail (Brevo).

## Updating dependencies

Edit `requirements/*.in`, then regenerate the hash-pinned lock files inside Python 3.12:

```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim-trixie sh -c "pip install -q pip-tools && pip-compile -q --generate-hashes --allow-unsafe --strip-extras -o requirements/base.txt requirements/base.in && pip-compile -q --generate-hashes --allow-unsafe --strip-extras -o requirements/dev.txt requirements/dev.in"
```

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.
