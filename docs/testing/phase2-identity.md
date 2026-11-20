# Phase 2 verification evidence (20 November 2026)

Scope: login, MFA for every account (decision of 19 Nov: "MFA for everyone"), brute-force
protection, password policy, password reset and change, first-login flow, sessions and security
e-mail alerts (proposal Sections 5.1, 5.2, 5.7 and 7).

## Automated tests (PostgreSQL 16)

155 passed: 111 from Phases 0–1 and 44 new in `src/accounts/tests/`.

| Area | What the tests prove |
|---|---|
| Login | CSRF token required; the same generic error for a wrong password and an unknown ID; a failed login is recorded (security event + audit) **without the password**; password alone never logs an MFA user in; deactivated accounts get the generic error; a signed-in user visiting login goes home |
| Brute force | 5 failures lock the account **even for the right password** afterwards (429); unknown IDs lock out too, so lockout reveals nothing; password spraying from one IP is throttled; a successful login resets the counter; the helpdesk unlock clears it |
| MFA | A valid code logs in and **rotates the session ID**; a code **cannot be replayed**; wrong codes are recorded and throttled (exponential delay); a half-finished login expires after 5 minutes; a recovery code works **exactly once** and e-mails the user; `?next=` cannot redirect off-site; the QR names the account and issuer; new recovery codes need a current authenticator code |
| First login | MFA enrolment, then the privacy notice, before anything else is reachable; 10 recovery codes shown once; consent recorded in `consents` and the audit log; a password-only session is signed out if the account gains MFA elsewhere (enrolment hijack) |
| Passwords | 12-character minimum; breached passwords refused; the HIBP request carries **only a 5-character hash prefix** with padding; HIBP outage fails open and is logged; the current and last 5 passwords cannot be reused |
| Reset | Same response for known and unknown e-mails; link works once and **ends every session**; link expires after 30 minutes; reset clears a lockout; a forged Host header is rejected (no poisoned links) |
| Change | Old password required; other sessions end, this one stays; audited |
| Invitations | `invite_user` creates an account without a password; the 30-minute link sets it; the next login goes to MFA setup |
| Sessions | Staff (30 min) and students (60 min) idle timeouts; sessions page lists devices and never shows raw session IDs; "sign out others" works; logout needs POST; `__Host-sessionid` and `__Host-device` cookies are Secure, HttpOnly, SameSite; authenticated pages send `no-store`; new-device e-mail only for an unknown browser |

**Bug found by the tests:** django-axes looked for the username under the model's field name
(`university_id`) while the login form sends `username`, so the lockout silently never fired.
Fixed with `AXES_USERNAME_FORM_FIELD = "username"`; the lockout tests now guard it.

## Live end-to-end check (dev stack, through Nginx + ModSecurity, as `lms_app`)

Script run inside the web container against `https://nginx:8443` with real Redis, Celery,
Mailpit and PostgreSQL. 16/16 passed:

| Step | Result |
|---|---|
| Invitation e-mail delivered to Mailpit with a 30-minute link | PASS |
| Password set through the single-use link; the same link refused the second time | PASS |
| First login goes to MFA setup; other pages blocked until setup is finished | PASS |
| QR code rendered as an inline SVG; MFA confirmed; 10 recovery codes shown once | PASS |
| After the privacy notice the home page opens; "two-step verification set up" e-mail sent | PASS |
| Next login: password alone leads to the code page; the replayed setup code is rejected | PASS |
| 5th wrong password returns the 429 lockout page (through Nginx and the WAF) | PASS |
| Security events (login_failed, lockout, mfa_failed) and audit entries (login, MFA enrolment, consent) recorded | PASS |
| Audit hash chain intact (15 rows); everything ran as the least-privilege role `lms_app` | PASS |

## Static analysis and configuration

| Check | Result |
|---|---|
| Ruff, Bandit `-ll` | Clean. Justified suppressions: SHA-1 (`S324`/`B324`/Semgrep) because the HIBP range API is keyed on SHA-1 (a lookup key, not password storage); `S310`/`B310` on the fixed `https://` HIBP URL; `nosemgrep sentinel-no-server-side-fetch` on the same call (constant host, only a hash prefix leaves) |
| Semgrep (p/django, p/python, p/secrets, custom rules) | 0 findings |
| `makemigrations --check` | No changes |
| `check --deploy --fail-level WARNING` (prod settings) | No issues, 1 silenced: `axes.W006`. It warns about lockouts keyed on cookies/User-Agent, which an attacker can rotate; ours is keyed on the account, and per-IP limits use a separate throttle with a NAT-friendly threshold (a 5-strike IP lock would let one attacker lock out a whole campus) |

## Design notes for the report

- **Two-step login state.** After the password the session only holds "user X is mid-login"
  (for 5 minutes). Django's `login()` runs after the code is verified, so the session ID changes
  exactly when privileges are granted.
- **Replay protection.** The last accepted TOTP time-step is stored; codes must be newer.
- **Recovery codes** have ~50 bits of entropy, so they are stored as SHA-256 hashes (a slow
  password hash adds nothing for random codes), and each is single-use.
- **Why `__Host-` cookies.** The prefix forces Secure, path `/` and no Domain attribute, so a
  sibling subdomain cannot overwrite or read them.
- **Reset timing.** Reset e-mails are queued to Celery, so the response time does not reveal
  whether an address has an account.
- **Admin site.** No user is Django-admin staff until roles exist (Phase 3), so the admin login
  cannot bypass MFA in the meantime.
