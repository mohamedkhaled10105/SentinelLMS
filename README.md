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

## Updating dependencies

Edit `requirements/*.in`, then regenerate the hash-pinned lock files inside Python 3.12:

```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim-trixie sh -c "pip install -q pip-tools && pip-compile -q --generate-hashes --allow-unsafe --strip-extras -o requirements/base.txt requirements/base.in && pip-compile -q --generate-hashes --allow-unsafe --strip-extras -o requirements/dev.txt requirements/dev.in"
```

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.
