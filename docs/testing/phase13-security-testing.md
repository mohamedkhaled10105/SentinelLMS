# Phase 13 verification evidence: security testing and remediation (30 November 2026)

Proposal references:

- **Section 7 (testing):** OWASP ZAP (authenticated), manual OWASP WSTG checks, Nmap, sqlmap, Nikto,
  testssl.sh, axe-core (WCAG 2.2 AA), pip-audit and Trivy; findings fixed and re-tested.
- **Section 5.4:** least privilege on the VM: the temporary passwordless `sudo` is removed as the last step.
- **Risk register:** R1, R2, R3, R9, R39 updated; new risks R95-R99.

All evidence is in `docs/evidence/phase13/`. Session cookies in the ZAP and sqlmap output are redacted.

## 1. Test environment and rules of engagement

Active tools (ZAP active scan, sqlmap, Nikto) submit thousands of payloads. They were run **only against a
local copy of the production build** with demo data, never against the public site (risk R97):

| Item | Setting |
|---|---|
| Stack | `compose.yaml` + `compose.scan.yaml`: the **production** `sentinellms-app` image and `sentinel.settings.prod` (DEBUG off, HSTS, `__Host-` cookies), PostgreSQL/Redis over TLS, Nginx + ModSecurity CRS 4 (blocking, paranoia 1) in front |
| Data | Demo accounts and courses only (`seed_demo`), no real personal data |
| Authentication | ZAP used a real session: Playwright signed in as the demo student with password **and TOTP**, and the session cookie was handed to ZAP (`shoot.py zapauth`). The session-expiry rule stops a scan from running unauthenticated without noticing |
| Network position | A forwarder container (`zapfwd`) on the app network so scanners reach Nginx the way the tunnel does |
| Public site | Only non-destructive checks (Nmap, testssl, response headers): section 5 |

## 2. Results at a glance

| Tool / method | What it tests | Result | Evidence |
|---|---|---|---|
| OWASP WSTG (scripted, 45 checks) | Authentication, sessions, access control (IDOR, escalation), input validation, configuration, error handling, client side | **45/45 pass** | `wstg-results.md` |
| OWASP ZAP baseline, authenticated | Passive checks on every page the student can reach | 1 Medium + 3 Low **fixed**; rest accepted (section 4) | `zap-baseline-student.html` → `zap-baseline-student-after.html` |
| OWASP ZAP full (active) scan, authenticated | SQLi, XSS, path traversal, command injection, SSRF, etc. on every form and parameter | **0 High, 0 injection findings**; 1 Medium (proxy disclosure) explained; 1 Low **fixed** | `zap-full-student.html` |
| sqlmap | SQL injection on the `format` parameter of `/reports/institution/` (signed in as the Executive), through the WAF **and** with the WAF bypassed | **Not injectable** either way; WAF answered 1,557 probes with 403 | `sqlmap.txt` |
| Nikto | Known server files, misconfiguration | No banner, no default files; scan stopped after 20 dropped connections (the WAF drops malformed probes) | `nikto.txt` |
| testssl.sh | TLS at the origin (Nginx) | TLS 1.2 and 1.3 only; no SSLv2/3, TLS 1.0/1.1; not vulnerable to CRIME, POODLE, BEAST, LOGJAM, Heartbleed, ROBOT | `testssl-origin.txt` |
| Nmap | Network segmentation and exposed ports | Edge network reaches only Nginx 8443; app and data tiers unreachable from the edge; data tier unreachable from the app tier except PostgreSQL/Redis for the app | `nmap.txt` |
| axe-core | WCAG 2.0/2.1/2.2 A and AA, 18 pages, 5 roles | **0 violations** (after one fix) | `axe-results.md` |
| pip-audit | Known CVEs in Python dependencies | **No known vulnerabilities** | `pip-audit.txt` |
| Trivy | Known CVEs in every container image | HIGH/CRITICAL with a fix: **0** for every image except 2 in Grafana's bundled Tempo library (R95) | `trivy.txt` |
| Automated tests | Unit, integration, access matrix | **308 passed** | CI and `pytest` |

## 3. Test cases (T-xx)

| ID | Test | Expected | Result |
|---|---|---|---|
| T-01 | Password alone does not sign in (MFA required for every account) | MFA step; protected pages refused | Pass (WSTG #1) |
| T-02 | Same error for unknown user and wrong password; identical reset response | No account enumeration | Pass (#2, #3) |
| T-03 | Account locks after 5 failed passwords, even for the right password | Locked | Pass (#4) |
| T-04 | Session cookie `__Host-`, Secure, HttpOnly, SameSite=Lax; ID changes after MFA | Flags set; no fixation | Pass (#5, #6) |
| T-05 | State-changing POST without CSRF token | 403 | Pass (#7) |
| T-06 | Stored XSS in a forum post; reflected XSS through a parameter | No script runs | Pass (#8, #9) |
| T-07 | Path traversal in a file URL | 400/403/404 | Pass (#10) |
| T-08 | IDOR: classmates and students of other courses open someone else's submission, transcript, message, advising record, gradebook, quiz attempt | 403/404 | Pass (#11-#20, #30) |
| T-09 | Vertical escalation: student opens role admin, security console, executive dashboard, breach register, DPO queue, exam admin, access review; requests a grade change | 403 | Pass (#21-#28) |
| T-10 | Separation of duties: a TA tries to release grades | No button; POST refused | Pass (#29) |
| T-11 | Forced browsing without signing in | Redirect to login | Pass (#31-#33) |
| T-12 | CSP without `unsafe-inline`/`unsafe-eval`; clickjacking protection; HSTS; other headers | Present | Pass (#34-#37) |
| T-13 | Server banner; PUT/DELETE/TRACE/PATCH | No version; 405 | Pass (#38-#42) |
| T-14 | Error page with DEBUG off; Django admin from the public edge; open redirect via `?next=` | No details; 404; stays on site | Pass (#43-#45) |
| T-15 | SQL injection with sqlmap, with and without the WAF | Not injectable | Pass |
| T-16 | ZAP authenticated active scan | No High; no injection | Pass |
| T-17 | Static files readable cross-origin (ZAP 10098 `Access-Control-Allow-Origin: *`) | No CORS header | **Failed → fixed → pass** (D-01) |
| T-18 | Cross-origin isolation headers (ZAP 90004 COEP/CORP) | Present on pages and static files | **Failed → fixed → pass** (D-02) |
| T-19 | WCAG colour contrast on every page | 0 violations | **Failed → fixed → pass** (D-03) |
| T-20 | Container images: no HIGH/CRITICAL CVE with a fix | 0 | **Failed → fixed → pass** except R95 (D-04) |
| T-21 | Python dependencies: no known CVE | 0 | Pass |
| T-22 | TLS protocols and known TLS attacks at the origin | TLS 1.2/1.3 only; not vulnerable | Pass |
| T-23 | Edge container cannot reach the app or data tiers; app tier cannot reach other data ports | Filtered | Pass |
| T-24 | Public site: only the tunnel is exposed, VM publishes no ports | Only Cloudflare's front ports | Pass (section 5) |
| T-25 | Public site: TLS at Cloudflare's edge | TLS 1.2/1.3, valid certificate | Valid certificate; **TLS 1.0/1.1 offered by Cloudflare's shared zone** (F-01, accepted until the own domain) |
| T-26 | Production Nginx: HSTS also on WAF 403 and rate-limit 429 responses | `Strict-Transport-Security` present | Pass (section 5) |
| T-27 | VM: no passwordless `sudo` left | `sudo` asks for the password | Pass (section 6) |
| T-32 | Stolen session cookie replayed from a second browser (`src/accounts/tests/test_session_hijack.py`, added 5 Dec 2026) | Works only while the session is alive; refused after sign-out, "sign out all other sessions" and password change; a cookie taken before MFA is useless | Pass (7 checks) |

## 4. Findings and what was done

### Fixed in this phase

| ID | Finding (source) | Fix | Re-test |
|---|---|---|---|
| D-01 | **Cross-Domain Misconfiguration (ZAP 10098, Medium):** WhiteNoise sent `Access-Control-Allow-Origin: *` on every static file | `WHITENOISE_ALLOW_ALL_ORIGINS = False`; test `test_static_files_do_not_allow_any_origin` | Gone in `zap-baseline-student-after` (R96) |
| D-02 | **COEP missing (pages) and CORP missing (static files) (ZAP 90004, Low)** | `Cross-Origin-Embedder-Policy: require-corp` in `SecurityHeadersMiddleware`; `Cross-Origin-Resource-Policy: same-origin` on static files through `WHITENOISE_ADD_HEADERS_FUNCTION`; two tests | Gone in the after report |
| D-03 | **Colour contrast (axe, serious):** the dark "Sign out" button in the navigation bar | `btn-outline-dark` | axe: 0 violations on all 18 pages |
| D-04 | **Trivy:** upstream PostgreSQL, Redis and Nginx images carried Alpine packages with fixed HIGH/CRITICAL CVEs; Loki 3.5.0, Alloy 1.9.0 and Grafana 12.0.0 were 18 months old | Own Dockerfiles (`docker/postgres`, `docker/redis`, `docker/nginx`) run `apk upgrade` at build (PostgreSQL also drops the unused `gosu`); Loki 3.7.11, Alloy v1.22.0, Grafana 12.4.16 | `trivy.txt` "After remediation": 0 except R95 |

### Found in the demo rehearsal on the production VM (1 Dec 2026) and fixed

| ID | Finding | Cause | Fix | Re-test |
|---|---|---|---|---|
| D-05 | **Uploads larger than 128 KB refused** with Nginx's plain "400 Bad Request" (ModSecurity rule 200002, "Failed to parse request body") | Phase 10 made Nginx read-only with an empty tmpfs on `/tmp`, which hid ModSecurity's `/tmp/modsecurity/*` folders; bodies over the 128 KB in-memory limit could not be buffered. The scans used small files, so they missed it | `MODSEC_TMP_DIR`, `MODSEC_UPLOAD_DIR`, `MODSEC_DATA_DIR` set to `/tmp` (`docker/nginx/Dockerfile`) | 1 MB multipart upload passes the WAF and reaches Django |
| D-06 | **ModSecurity audit log stored session cookies, CSRF tokens and page content** (request and response headers and body) for every refused request; the log is shipped to Loki | Default audit log parts `ABIJDEFHZ` | `MODSEC_AUDIT_LOG_PARTS=AHZ`: only the transaction header and the rules that fired; URI and status stay in the access log, joined by the request ID (risk R87) | Blocked request with a marker cookie: marker found 0 times in the logs |
| D-07 | Nginx's default 400 page showed the server name | No `error_page 400` | Own "Request not accepted" page with the request ID | Malformed multipart → SentinelLMS page, HTTP 400 |
| D-08 | Every MFA code refused on the VM | NTP was off; the clock fell ~100 s behind after the VM was saved and resumed | `timedatectl set-ntp true` in `harden.sh` (risk R100) | `System clock synchronized: yes`; sign-in with a phone authenticator works |

The session that appeared in the D-06 log output was ended (signed out) straight away.

### Defects found and fixed in earlier phases (for completeness)

| Phase | Defect | Found by | Fix |
|---|---|---|---|
| 2 | django-axes looked for the wrong form field, so lockout never fired | Test | `AXES_USERNAME_FORM_FIELD`; lockout tests |
| 3 | Refusal events lost when the request transaction rolled back | Test | `DenialLoggingMiddleware` (R38) |
| 4 | WAF block page named the server | Screenshot review | Own error pages with request ID |
| 6 | Inline `style=` ignored under strict CSP | Screenshot review | CSS classes; regression test for inline styles/scripts in every template |
| 7 | `announcement.read` on a global role reached every course | Test | Also require `offering.read` (R75) |
| 9 | Soft-deleted assessments crashed the dashboard | Live check | Skip deleted items (R82) |
| 10 | CRS blocked legitimate teaching content with code examples | Live check | Narrow exclusion rule 1001 (R48) |

### Accepted or explained (not fixed, with reasons)

| Finding | Why it is accepted |
|---|---|
| **Dangerous JS Functions (ZAP 10110, Low):** `eval(` inside the vendored htmx library | htmx only evaluates attribute code when `allowEval` is on. Our `htmx-config` sets `allowEval: false` and `allowScriptTags: false`, the CSP has no `unsafe-eval`, and nh3 strips `hx-*` attributes from user content (R98) |
| **Private IP Disclosure (ZAP 2, Low):** the account-security page shows the IP of the user's own sessions | That is the purpose of the page (spot an unknown device); each user sees only their own sessions. In the scan the IP was a Docker address |
| **Proxy Disclosure (ZAP 40025, Medium):** ZAP noticed that a proxy sits in front of the application | Only the fact that a proxy exists is visible: the server is reported as "Unknown", with no product names or versions (`server_tokens off`, no `Server` banner). Every Cloudflare-fronted site discloses this |
| **HSTS missing (ZAP 10035, Low)** on some responses | The scan used the development Nginx build, whose `HSTS_HEADER` is empty on purpose (localhost). Production Nginx is checked in section 5 |
| **Cookie Slack Detector, User Agent Fuzzer, cache directives (Informational)** | Expected behaviour: responses differ when the session cookie is removed (sign-in required); authenticated pages are `no-store` |
| **Trivy: 2 HIGH in Grafana's bundled Tempo library** | No fixed Grafana release yet; Grafana is reachable only on the VM's loopback through an SSH tunnel and the Tempo data source is not used (R95) |
| **Nikto stopped at 20 errors** | ModSecurity drops Nikto's malformed requests (connection closed), which Nikto counts as errors. The requests it did complete found nothing |

### Found outside SentinelLMS (reported to the owner)

Nmap of the laptop's Wi-Fi address showed a **Windows PostgreSQL service listening on all interfaces
(5432)** and the Windows file-sharing ports open. Neither belongs to SentinelLMS (its own ports are all
filtered), but the laptop hosts the VM, so it is recorded as R99 with the advice: set the Wi-Fi network
profile to **Public**, and stop the Windows PostgreSQL service or bind it to `127.0.0.1`.

## 5. Public checks on the production VM

The final code was deployed to the VM with `scripts/vm/quicktunnel_up.sh`, which now also builds the
hardened PostgreSQL and Redis images. The site then ran at a new quick-tunnel address
(`https://til-specially-nations-cabin.trycloudflare.com` on 30 Nov). Evidence: `public-checks.txt`, plus the
`curl` checks below.

| Check | Result |
|---|---|
| **Nmap, top 1000 ports of the public hostname** | Only Cloudflare's own front ports answer (80, 443, 8080, 8443 on Cloudflare addresses). The VM's address is never exposed: the tunnel is outbound only |
| **Ports the VM listens on** (`ss`, non-loopback) | Only SSH 22, which UFW allows only from the VirtualBox NAT (Phase 12). Grafana is on loopback |
| **HSTS on a normal page** (public) | `max-age=31536000; includeSubDomains; preload` |
| **HSTS on a WAF block** (`?q=<script>…`, public and straight from Nginx) | 403 **with** HSTS, so the dev-build ZAP finding does not apply to production |
| **HSTS on a rate-limit refusal** (password-reset page, 9 quick requests) | Requests 7-9 refused with **429 with HSTS**: the auth limit (10/min, burst 5) works through the tunnel |
| **Static files** (public) | No `Access-Control-Allow-Origin`; `Cross-Origin-Resource-Policy: same-origin` (D-01, D-02 live) |
| **CSP, X-Frame-Options** (public) | Same strict policy as in the WSTG run |
| **testssl.sh at Cloudflare's edge** | Certificate valid (Google Trust Services, `*.trycloudflare.com`), HSTS 1 year, not vulnerable to Heartbleed, ROBOT, POODLE, LOGJAM. **But TLS 1.0 and 1.1 are offered, with SWEET32 (3DES) and LUCKY13/BEAST warnings** |

**Finding F-01 (accepted for the interim set-up, R42):** the TLS 1.0/1.1 and old ciphers come from
Cloudflare's shared `trycloudflare.com` zone, which we cannot configure. Our own origin offers only TLS 1.2
and 1.3 (`testssl-origin.txt`). Modern browsers refuse TLS 1.0/1.1 anyway, so a real user's connection still
uses TLS 1.3. With the university's own domain this is one Cloudflare setting (**Minimum TLS Version 1.2**,
plus TLS 1.3 on), which is part of the named-tunnel plan.

## 6. Final hardening step: passwordless sudo removed

During set-up, the automated scripts used a temporary `NOPASSWD` sudo rule
(`/etc/sudoers.d/90-sentinel-setup`). After the final deployment and scans, `scripts/vm/finalise_sudo.sh`
removed it. The script first checks that the administrator has a usable password and is in the `sudo` group
(so nobody is locked out), then confirms that no other `NOPASSWD` rule remains.

```
Removed /etc/sudoers.d/90-sentinel-setup.
sudoers syntax OK.
Passwordless sudo is gone: administrative commands now ask for mohamed's password.
$ sudo -n true
sudo: a password is required
```

From now on every administrative command on the VM (unlocking the data disk, deployments, restores) needs
the administrator's own password, and auditd records each `sudo` use (risk R93).

## Reproducing the tests

```bash
# Production image locally, with demo data
docker compose -f compose.yaml -f compose.dev.yaml -f compose.scan.yaml up -d
python scripts/screenshots/shoot.py wstg      # 45 WSTG checks -> docs/evidence/phase13/wstg-results.md
python scripts/screenshots/shoot.py zapauth   # signs in with TOTP, hands the session cookie to ZAP
python scripts/screenshots/shoot.py axe       # WCAG 2.2 AA on 18 pages
```

Each ZAP, sqlmap, Nikto, testssl, Nmap and Trivy evidence file starts with the target and the time of the run.
