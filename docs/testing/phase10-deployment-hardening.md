# Phase 10 verification evidence: deployment hardening

Part 1 (30 November 2026) covers everything that does not need the real domain. Part 2 (named tunnel,
Cloudflare Origin CA, DNSSEC, Brevo with SPF/DKIM/DMARC, edge settings, VM redeploy) is added when the
domain is ready.

Proposal references: Section 4 ("PostgreSQL and Redis listen only on the internal data network, with
scram-sha-256 authentication over TLS"; "Role-based privileges, TLS, internal network only") and Section
5.4 (containers read-only where possible). Risks R18, R42, R48 and R62.

## 1. TLS inside the data network

| Item | Configuration |
|---|---|
| Internal CA | `scripts/gen_secrets.py` creates a private P-256 CA (5 years, `pathlen:0`) and server certificates for `postgres` and `redis`. Each certificate's SAN holds the service name and fixed IP, with `serverAuth` only. The CA key stays in `secrets/` (0600) and is never mounted into a container. |
| PostgreSQL | `ssl=on`, `ssl_min_protocol_version=TLSv1.2`. The private key is copied to tmpfs as 0600 at start, because PostgreSQL refuses a key that others can read. Production `pg_hba.conf` accepts the three application roles over **`hostssl` only**, with scram-sha-256. |
| Django → PostgreSQL | `sslmode=verify-full`, `sslrootcert=/run/secrets/internal_ca`, for both the `default` (lms_app) and `reports` (lms_readonly) connections and for the migrate job (lms_migrate). Also enabled in development, so the configuration is exercised every day. |
| Redis | TLS only: `port 0`, `tls-port 6379`, TLS 1.2/1.3. The health check also uses TLS. |
| Django and Celery → Redis | `rediss://` with `ssl_cert_reqs=required`, `ssl_ca_certs` = the internal CA, and hostname checking. Used for the caches and sessions, the Celery broker and the result backend. |

**Live check (dev stack):**

| Check | Result |
|---|---|
| `pg_stat_ssl` for the application's connection | `lms_app … ssl=t TLSv1.3` |
| PostgreSQL log for the reports connection | `user=lms_readonly … application_name=sentinel-reports SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384)` |
| Plain-text Redis client | `Connection reset by peer` (refused) |
| Celery worker | `Connected to rediss://lms:**@redis:6379/2` |
| Full Phase 9 browser run (sign-in, sessions, reports, transcripts) over the new links | PASS |
| Test suite | 291 passed |

## 2. Read-only Nginx edge (R18 closed)

The upstream ModSecurity image writes its configuration at every start, so Nginx previously ran with a
writable root filesystem. `docker/nginx/Dockerfile` instead:

- runs the upstream start-up scripts **once at build time**;
- bakes in our template, proxy settings and CRS exclusions;
- receives the hostname, admin path and HSTS header as build arguments;
- starts Nginx directly.

At run time the container is `read_only: true`. The only tmpfs mounts are `/tmp`, `/var/cache/nginx` and
`/var/log/modsecurity`, each owned by the nginx user (uid 101) with mode 0700.

| Check | Result |
|---|---|
| `docker inspect … ReadonlyRootfs` | `true` |
| `touch /etc/nginx/x` inside the container | `Read-only file system` |
| Health check | healthy |
| Login page | 200; security headers present |
| SQL injection probe (`?q=1' OR '1'='1`) | 403 from the WAF |
| XSS probe (`?q=<script>alert(1)</script>`) | 403 from the WAF |

## 3. WAF tuning for teaching content (R48)

Rule `1001` in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` removes only the rules tagged `attack-xss`,
only for the `body` argument, and only on POSTs to the rich-text endpoints: material add/edit,
announcements, forum threads and replies. "Passed to Django" below means the WAF let the request through
and Django answered. It still requires a signed-in user, CSRF and permission, and it cleans the text
with nh3.

| Probe (anonymous POST) | Result |
|---|---|
| `body=<script>alert(1)</script>` to `/talk/<id>/forum/` | Passed to Django (`upstream_status 403`: CSRF/login) |
| `title=<script>alert(1)</script>` to the same endpoint | Blocked by the WAF (no upstream) |
| `body=1' UNION SELECT password_hash FROM users--` to the same endpoint | Blocked by the WAF (CRS 942100, 942190, 942270, 942360) |
| `body=<script>…` to `/courses/` (not a rich-text endpoint) | Blocked by the WAF |

## 4. VM deployment script

`scripts/vm/quicktunnel_up.sh`:

- creates the internal CA on the VM if it is missing;
- keeps the CA key at 0600;
- no longer writes `DB_SSLMODE=disable`;
- builds the Nginx image for the VM's hostname.

The VM is redeployed in part 2.
