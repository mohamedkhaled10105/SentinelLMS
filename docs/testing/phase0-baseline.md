# Phase 0 verification evidence (16 November 2026)

Stack: `docker compose -f compose.yaml -f compose.dev.yaml` on Docker Desktop (WSL 2 capped at 3 GB).

## Static analysis and dependencies

| Check | Command | Result |
|---|---|---|
| Ruff (incl. flake8-bandit) | `ruff check .` | All checks passed |
| Bandit | `bandit -c pyproject.toml -r src -ll` | No issues (one justified `nosec B108` for Gunicorn's `/dev/shm`) |
| Semgrep | `p/django`, `p/python`, `p/secrets` + `security/semgrep/` | 0 findings. Canary file confirmed the custom rules fire (`mark_safe`, `\|safe`, raw SQL, `csrf_exempt`) |
| pip-audit | `pip-audit --strict --require-hashes --disable-pip -r requirements/base.txt` | No known vulnerabilities |
| Trivy image | `trivy image --severity HIGH,CRITICAL --ignore-unfixed sentinellms-app:prod` | 0 findings |
| Trivy config | `trivy config .` | Dockerfile: 0 misconfigurations |
| Django deploy check | `manage.py check --deploy --fail-level WARNING` (prod settings, inside the prod image) | No issues |
| Tests | `pytest` against PostgreSQL 16 | 24 passed |

## Live checks through Nginx + ModSecurity (https://localhost:8443)

| Check | Expected | Observed |
|---|---|---|
| XSS `?q=<script>` | 403 | 403 |
| SQL injection `?id=1' OR '1'='1` | 403 | 403 |
| Path traversal `?file=../../../../etc/passwd` | 403 | 403 |
| Command injection `?cmd=;cat /etc/passwd` | 403 | 403 |
| Scanner user agent `sqlmap` | 403 | 403 |
| Admin path on public listener | 404 | 404 |
| `/healthz`, `/.git/config` | 404 | 404 |
| `PUT /` | 405 | 405 |
| Unknown `Host` header | connection closed | closed (444) |
| TLS 1.1 | refused | refused; TLS 1.3 negotiated |
| 200 parallel requests | some 429 | 60 × 200, 140 × 429 |
| `Server` header | absent | absent |
| SRI of served Bootstrap/HTMX | matches `integrity` | matches |
| Security headers | once each | X-Frame-Options, CSP, nosniff, Referrer-Policy, Permissions-Policy, COOP, CORP |
| Cookies | `__Host-`, Secure, HttpOnly, SameSite=Lax | as expected |
| WAF block page headers | fallback CSP + XFO | present |

## Isolation and hardening

| Check | Result |
|---|---|
| Nginx → PostgreSQL / Redis | name does not resolve (not on the data network) |
| Data network → internet | blocked (`internal: true`) |
| Web → PostgreSQL | allowed |
| Container users | web/worker 10001, postgres 70, redis 999, nginx 101, mailpit 65534 |
| Read-only root filesystem | web, worker, postgres, redis, mailpit. **Exception:** Nginx (image rewrites config at start-up), fixed in Phase 10 (risk R18) |
| Capabilities | `cap_drop: ALL`, `no-new-privileges` on every service |
| Published ports | only `127.0.0.1:8443` (Nginx) and `127.0.0.1:8025` (Mailpit, dev only) |
| `lms_app` DDL | `CREATE TABLE`, `DROP TABLE`, `ALTER TABLE` all denied |
| Celery worker | responds to ping |
