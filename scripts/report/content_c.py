"""Sections 4 and 5."""
from pathlib import Path

HERE = Path(__file__).parent
FIGS = HERE / "figs"
EV = Path(r"C:\Users\hp\Desktop\SentinelLMS\docs\evidence")

BLOCKS = [
    ("pagebreak",),
    ("h1", "4. Secure Web Application Design & Implementation (20% of Mark)"),
    ("mlo", "Aligned with MLO 3, MLO 4 & Milestone 3"),
    ("h2", "4.1 Application Overview & Technology Stack"),
    ("bl", "Framework & Core Functionalities",
     "SentinelLMS is a **modular monolith** in **Django 5.2 LTS** (Django Software Foundation, 2026) (security support until April 2028) on "
     "Python 3.12, with **PostgreSQL 16**, **Redis 7** (sessions, cache, Celery queue), **Celery** workers, "
     "**ClamAV**, **Nginx with ModSecurity v3 and OWASP CRS 4**, **cloudflared**, and **Loki, Alloy and "
     "Grafana**. Everything runs as hardened containers (non-root, `no-new-privileges`, read-only where "
     "possible) in an Ubuntu Server 24.04 VM. I chose a monolith over microservices because it gives one "
     "codebase and one authentication path to secure, which is realistic for one developer and removes a whole "
     "class of service-to-service authentication flaws. Pages are rendered on the server, with htmx for small "
     "updates, so there is no open JSON API to protect."),
    ("p", "Eleven Django apps implement the features in the proposal, all behind sign-in and MFA:"),
    ("bl", "Accounts", "no self-registration: students are created by the Registrar, staff by the System "
                       "Administrator, through e-mailed single-use invitations. Sign-in is password plus TOTP; "
                       "recovery codes, password reset, a sessions page and alerts for new devices are included."),
    ("bl", "RBAC", "15 roles, each granted within a scope, with a security-awareness page staff must read before "
                   "their roles activate, and quarterly access reviews by Heads of Department."),
    ("bl", "Organisation, courses, content", "faculties, departments, programmes, course approval by the Dean, "
                                             "offerings, enrolments, materials with release dates, and scanned uploads."),
    ("bl", "Assessments", "assignments with signed submission receipts, quizzes marked on the server, grades "
                          "(draft → released → locked), and a three-step grade-change approval."),
    ("bl", "Communication and attendance", "announcements, moderated forums, contacts-only messages, attendance "
                                           "sheets, and advising notes."),
    ("bl", "Reports", "role dashboards, transcripts with verification, exam timetables, and anonymised QA results."),
    ("bl", "Audit and privacy", "hash-chained audit log and security console; consents, data-subject requests, "
                                "exports, the retention job and the breach register."),
    ("p", "The database has **38 tables** with random UUID keys, so IDs cannot be guessed. The application "
          "connects through three least-privilege roles: `lms_migrate` (DDL, deployments only), `lms_app` "
          "(no DDL, insert-only on `audit_log`) and `lms_readonly` (reports, no access to encrypted columns)."),

    ("h2", "4.2 Secure Application Architecture"),
    ("bl", "Data Flow & Trust Boundaries",
     "Figure 4 shows the level-1 DFD and its five trust boundaries. Nothing from the browser is trusted until "
     "three checks have passed it, in this order:"),
    ("num", "the WAF in Nginx (2.0) blocks attack patterns and applies rate limits;"),
    ("num", "Django authenticates the session, which needs both the password and the TOTP code (3.0);"),
    ("num", "the scoped RBAC check authorises the specific object (4.0)."),
    ("p", "The data stores (D1-D4) sit on a Docker network marked `internal`, which has no route to the internet. "
          "Only the application can reach them, over TLS, each with its own database role. Uploaded files cross "
          "an extra boundary: they stay in quarantine until ClamAV and a content-type check pass them (5.0). The "
          "API gateway in this design is the Nginx and ModSecurity reverse proxy. The administrator's path (SSH on "
          "the laptop's loopback, Grafana through an SSH tunnel) never crosses the public boundary."),
    ("img", FIGS / "fig_dfd.png", "Level-1 data flow diagram with trust boundaries TB1-TB5", 6.7),

    ("h2", "4.3 Implemented Security Controls (with Code Evidence)"),
    ("bl", "Authentication & Session Management",
     "Passwords follow NIST SP 800-63B-4 (Temoshok et al., 2025): a 12-character minimum, a breached-password check (Have I Been Pwned "
     "k-anonymity range API: only 5 hex characters of the SHA-1 hash leave the server), the last 5 passwords "
     "refused, and no forced rotation or composition rules. Passwords are hashed with Argon2id. After 5 "
     "failures the account locks for 15 minutes (django-axes, counters in Redis), whatever IP the attempts come "
     "from, and a separate per-IP throttle slows password spraying. The login error is the same for unknown "
     "users and wrong passwords. **Every account must enrol TOTP MFA** before reaching any page. The session ID "
     "changes after MFA, and sessions expire after 30 minutes of inactivity for staff or 60 for students."),
    ("code", '''# src/sentinel/settings/base.py (excerpt)
SESSION_COOKIE_NAME = "__Host-sessionid"   # __Host-: Secure, path=/, no Domain -> no subdomain injection
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True             # not readable by JavaScript (XSS cannot steal it)
SESSION_COOKIE_SAMESITE = "Lax"            # with CSRF tokens on every POST
SESSION_SAVE_EVERY_REQUEST = True          # sliding idle timeout

PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]   # Argon2id
AUTH_PASSWORD_VALIDATORS = [ ...MinimumLengthValidator {"min_length": 12}, CommonPasswordValidator,
    "accounts.validators.PasswordHistoryValidator" {"history": 5},
    "accounts.validators.BreachedPasswordValidator" ]                    # HIBP range API

AXES_FAILURE_LIMIT = 5                     # lock the account after 5 failures
AXES_COOLOFF_TIME = 0.25                   # 15 minutes; the helpdesk can unlock earlier
AXES_LOCKOUT_PARAMETERS = ["username"]     # per account; per-IP throttling is separate''',
     "Session cookie, password and lockout settings"),
    ("p", "**SameSite=Lax instead of Strict.** Strict would break the e-mailed invitation and reset links, "
          "because a cookie-less first request would look like a signed-out user. CSRF is covered by Django's "
          "token on every POST and htmx request, and no state changes with GET, which was tested (T-05)."),
    ("bl", "Authorization & Access Control",
     "Every view calls one central checker. `has_perm` looks for an **active** grant (not revoked or expired, "
     "MFA enrolled, awareness page acknowledged for staff) of a role that holds the permission, **and** whose "
     "scope covers the object. Lists are filtered in the database query with `offering_filter`, so other "
     "students' records are never even loaded. A refusal raises `PermissionDenied`, and middleware logs it "
     "outside the request transaction, so the rollback does not erase the evidence (defect found in Phase 3, "
     "R38)."),
    ("code", '''# src/rbac/access.py
def require(request, perm: str, obj=None) -> None:
    if not has_perm(request.user, perm, obj):     # role + permission + scope must all match
        raise PermissionDenied(perm)               # logged by rbac.middleware.DenialLoggingMiddleware

# src/assessments/views.py - downloading a submission (IDOR-safe)
@never_cache
@login_required
@require_GET
def submission_download(request, pk):
    sub = get_object_or_404(Submission.objects.select_related(...), pk=pk)   # pk is a random UUID
    own = sub.student_id == request.user.pk
    access.require(request, "submission.read_own" if own else "submission.read", sub)  # scope checked
    ...
    audit.record("submission.download", obj=sub, request=request, details={"sha256": sub.sha256})
    response = FileResponse(open(path, "rb"), as_attachment=True, ...)
    response["Content-Security-Policy"] = "sandbox; default-src 'none'"   # file can never run as a page

# src/courses/views.py - lists are filtered in SQL, not after loading
CourseOffering.objects.filter(access.offering_filter(request.user, "offering.read"))''',
     "Server-side, scope-aware authorisation"),
    ("p", "**Separation of duties** is built into the catalogue. A TA can draft grades but not release them. A "
          "Lecturer releases grades, but only the Registrar approves a change to a locked grade, after the Head "
          "of Department endorses it. The System Administrator cannot read grades, submissions or messages, and "
          "nobody can grant themselves a role. 45 WSTG checks tried every horizontal (IDOR) and vertical "
          "escalation path, and all were refused (T-08 to T-10)."),
    ("img", EV / "phase3" / "03-access-denied.png", "A student opening another student's record: refused with a request "
                                                    "ID, and the refusal is logged as a security event", 4.6),
    ("bl", "Input Validation & Output Encoding",
     "All database access uses the Django ORM, so every query is parameterised. There is no raw SQL built from "
     "input. Forms whitelist their fields, so users cannot set fields such as `is_staff` (mass assignment). "
     "Templates auto-escape every value. Rich text (forum posts, materials, announcements) is cleaned with "
     "**nh3** against an allow-list of tags, and `hx-*` attributes are stripped. A Semgrep rule blocks "
     "`mark_safe` and `|safe`. The **Content-Security-Policy** allows scripts and styles from the site itself "
     "only, with no `unsafe-inline` or `unsafe-eval`. A test fails the build if any template contains an inline "
     "`style=`, `<style>`, `<script>` or event handler. Uploads are checked by **content** (libmagic), not by "
     "name: a renamed `.exe` is refused."),
    ("code", '''# src/sentinel/settings/base.py - Content Security Policy (django-csp 4)
CONTENT_SECURITY_POLICY = {"DIRECTIVES": {
    "default-src": [SELF], "script-src": [SELF], "style-src": [SELF],   # no inline, no eval, no CDN
    "img-src": [SELF, "data:"], "form-action": [SELF],
    "frame-ancestors": [NONE],                                           # no clickjacking
    "base-uri": [NONE], "object-src": [NONE], "upgrade-insecure-requests": True }}

# src/content/uploads.py - the type comes from the bytes, and must agree with the extension
mime = magic.from_file(str(path), mime=True)
if extension not in ALLOWED_TYPES.get(mime, set()):
    raise ValidationError("The file content does not match its extension or is not an allowed type ...")''',
     "CSP and content-based upload validation"),
    ("img", EV / "phase4" / "05-xss-attempt-blocked-by-waf.png",
     "Defence in depth: an XSS payload is stopped by ModSecurity before it reaches Django", 4.6),
    ("bl", "Data Protection & Secrets Management",
     "National IDs, phone numbers, TOTP secrets and advising notes use `EncryptedTextField`, which encrypts with "
     "Fernet **in Python before the value reaches PostgreSQL**. Equality look-ups use a separate HMAC blind "
     "index, and every other filter on the plaintext is refused by design. HTTPS is enforced with "
     "`SECURE_SSL_REDIRECT` and **HSTS for 1 year with preload**. Inside the VM, every hop is encrypted too: "
     "cloudflared → Nginx, and Django → PostgreSQL and Redis with certificate verification. Secrets (database "
     "passwords, the Django key, Fernet and HMAC keys) are generated per environment by `gen_secrets.py`. They "
     "are mounted as **Docker secrets** at `/run/secrets` and never put in images, environment variables or Git "
     "(`.gitignore` plus Semgrep `p/secrets` in CI). The data disk is LUKS2-encrypted and stays locked after a "
     "reboot until an administrator types the passphrase, so the system fails closed."),
    ("code", '''# src/core/fields.py
class EncryptedTextField(models.TextField):
    """The database only ever sees Fernet tokens (AES + HMAC)."""
    def get_prep_value(self, value):                 # on the way IN to PostgreSQL
        value = super().get_prep_value(value)
        return crypto.encrypt(value) if value else value
    def from_db_value(self, value, expression, connection):   # on the way OUT
        return crypto.decrypt(value) if value else value
    def get_lookup(self, lookup_name):               # no LIKE / = on ciphertext: use the blind index
        if lookup_name != "isnull":
            raise FieldError(f"'{self.name}' is encrypted ... use its blind-index column instead.")

-- src/audit/migrations/0002_audit_chain_triggers.py: the database protects the audit log itself
NEW.prev_hash := coalesce(last_hash, repeat('0', 64));
NEW.row_hash  := encode(sha256(convert_to(NEW.prev_hash || audit_log_payload(NEW), 'UTF8')), 'hex');
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION sentinel_forbid_change();      -- RAISE EXCEPTION: append-only
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM lms_app;''',
     "Field-level encryption and the tamper-evident audit log"),

    # ------------------------------------------------------------------ Section 5
    ("pagebreak",),
    ("h1", "5. Security Testing, Code Review & Evaluation (20% of Mark)"),
    ("mlo", "Aligned with MLO 4 & Milestone 4"),
    ("h2", "5.1 Security Testing Methodology"),
    ("bl", "SAST & DAST Approach",
     "Testing ran at three levels, and every finding was fixed and re-tested:"),
    ("bl", "Static analysis (SAST) on every push (GitHub Actions)",
     "**Ruff** with flake8-bandit rules; **Bandit**; **Semgrep** (registry packs for Django, OWASP Top 10 and "
     "secrets, plus project rules such as \"no `mark_safe`\"); **pip-audit** against hash-pinned requirements; "
     "**Trivy** on the production image and on the Dockerfile and compose configuration; Django "
     "`check --deploy --fail-level WARNING`; and **301 automated tests**, including an access matrix that tries "
     "every protected page with every role. A finding fails the build."),
    ("bl", "Manual code review",
     "Every view was reviewed against the OWASP ASVS 5.0 Level 2 checklist (OWASP Foundation, 2025b) (authorisation call present, scope "
     "filter in the query, POST-only state changes, audit record). The template test enforces the CSP rules."),
    ("bl", "Dynamic testing (DAST)",
     "A scripted **OWASP WSTG** run (OWASP Foundation, 2020) with 45 checks; an **authenticated OWASP ZAP** baseline and full active scan, "
     "where Playwright signed in with the password *and TOTP* and passed the session to ZAP; **sqlmap**; "
     "**Nikto**; **testssl.sh**; **Nmap** inside the Docker networks and against the public host; **axe-core** "
     "for WCAG 2.2 AA; and the **Lynis** host audit."),
    ("p", "**Rules of engagement:** active scans (thousands of payloads) ran only against a local copy of the "
          "**production** image with demo data, never against the public site (R97). Only non-destructive "
          "checks (Nmap, testssl, headers) touched the live URL."),
    ("h2", "5.2 Vulnerability Scan & Code Review Results"),
    ("p", "Table 12 lists the test cases. Results marked *Failed → Passed* were real findings, fixed in code and "
          "re-tested. Rows T-28 to T-31 were found during the **demo rehearsal on the production VM** (1 December "
          "2026). They show why testing on the real deployment matters: the scans used small files, so they "
          "could not trigger the upload defect."),
    ("table", ["Test ID", "Test Type", "Target Endpoint / Module", "Vulnerability / Check", "Initial Result",
               "Remediation Applied", "Status"],
     [["T-01", "DAST - WSTG", "/accounts/login/", "Password alone signs in", "Passed", "MFA mandatory for every account", "Passed"],
      ["T-02", "DAST - WSTG", "login, reset", "Account enumeration", "Passed", "Identical errors and timing", "Passed"],
      ["T-03", "DAST - WSTG", "/accounts/login/", "No brute-force lockout", "Failed (Phase 2)",
       "Fixed axes form field; lock after 5", "Passed"],
      ["T-04", "DAST - WSTG", "Session cookie", "Insecure flags / fixation", "Passed", "__Host-, Secure, HttpOnly, SameSite; rotate after MFA", "Passed"],
      ["T-05", "DAST - WSTG", "All POST forms", "CSRF", "Passed", "Django CSRF on every POST/htmx", "Passed"],
      ["T-06", "DAST - WSTG", "/talk/<id>/forum/, query params", "Stored and reflected XSS", "Passed", "Auto-escaping, nh3, CSP, WAF", "Passed"],
      ["T-07", "DAST - WSTG", "File download URLs", "Path traversal", "Passed", "UUID names, store outside web root", "Passed"],
      ["T-08", "DAST - WSTG", "/assess/, /talk/, /reports/ (transcripts, advisees)", "IDOR across students and courses", "Passed",
       "Scope check + query filter", "Passed"],
      ["T-09", "DAST - WSTG", "/access/, /reports/, /privacy/breaches/", "Vertical privilege escalation", "Passed", "Default-deny RBAC", "Passed"],
      ["T-10", "SAST - Review", "Grade release", "TA releases grades (SoD)", "Passed", "Permission absent from TA role", "Passed"],
      ["T-11", "DAST - WSTG", "All pages", "Forced browsing unauthenticated", "Passed", "login_required + MFA middleware", "Passed"],
      ["T-12", "DAST - WSTG", "Global headers", "CSP, clickjacking, HSTS", "Failed (Phase 6)",
       "Inline styles removed; template regression test", "Passed"],
      ["T-13", "DAST - Nikto", "Nginx", "Version banner, PUT/TRACE", "Passed", "server_tokens off; 405", "Passed"],
      ["T-14", "DAST - WSTG", "Errors, /admin, ?next=", "Debug info, admin exposure, open redirect", "Passed",
       "DEBUG off; admin not routed at the edge", "Passed"],
      ["T-15", "DAST - sqlmap", "/reports/institution/?format=", "SQL injection (with and without WAF)", "Passed",
       "ORM; WAF blocked 1,557 probes", "Passed"],
      ["T-16", "DAST - ZAP active", "Every form and parameter", "SQLi, XSS, traversal, command injection, SSRF",
       "Passed", "No High, no injection findings", "Passed"],
      ["T-17", "DAST - ZAP", "/static/*", "CORS `Access-Control-Allow-Origin: *` (Medium)", "Failed",
       "WHITENOISE_ALLOW_ALL_ORIGINS = False + test (D-01)", "Passed"],
      ["T-18", "DAST - ZAP", "Pages, static", "Missing COEP / CORP (Low)", "Failed", "Headers added + tests (D-02)", "Passed"],
      ["T-19", "DAST - axe", "18 pages, 5 roles", "WCAG colour contrast", "Failed", "Button colour fixed (D-03)", "Passed"],
      ["T-20", "SAST - Trivy", "Container images", "HIGH/CRITICAL CVE with a fix", "Failed",
       "Own Dockerfiles with apk upgrade; newer Loki/Alloy/Grafana (D-04)", "Passed*"],
      ["T-21", "SAST - pip-audit", "Python dependencies", "Known CVEs", "Passed", "Hash pinning, Dependabot", "Passed"],
      ["T-22", "DAST - testssl", "Origin Nginx", "Weak TLS, known attacks", "Passed", "TLS 1.2/1.3 only", "Passed"],
      ["T-23", "DAST - Nmap", "Docker networks", "Segmentation", "Passed", "Edge reaches only Nginx 8443", "Passed"],
      ["T-24", "DAST - Nmap", "Public hostname", "Exposed ports on the VM", "Passed", "Outbound tunnel only", "Passed"],
      ["T-25", "DAST - testssl", "Cloudflare edge", "TLS 1.0/1.1 offered (F-01)", "Failed",
       "Not configurable on the shared trycloudflare zone", "Accepted (R42)"],
      ["T-26", "DAST - curl", "WAF 403, rate-limit 429", "HSTS on error responses", "Passed", "always flag on headers", "Passed"],
      ["T-27", "Config review", "VM sudoers", "Passwordless sudo left", "Failed", "finalise_sudo.sh removed it", "Passed"],
      ["T-28", "Live rehearsal", "Uploads > 128 KB", "Request body refused (400, CRS 200002)", "Failed",
       "ModSecurity tmp dirs on tmpfs fixed (D-05)", "Passed"],
      ["T-29", "Live rehearsal", "ModSecurity audit log", "Session cookies and pages logged (R87)", "Failed",
       "Audit parts AHZ only; marker cookie found 0 times (D-06)", "Passed"],
      ["T-30", "Live rehearsal", "Nginx 400 page", "Server name disclosed", "Failed", "Own error page with request ID (D-07)", "Passed"],
      ["T-31", "Live rehearsal", "VM clock", "Valid MFA codes refused (NTP off)", "Failed",
       "timedatectl set-ntp in harden.sh and unlock script (D-08, R100)", "Passed"]],
     [0.42, 0.85, 1.15, 1.3, 0.62, 1.6, 0.66],
     "Security test cases, results and remediation (* except two HIGH CVEs in Grafana's bundled Tempo library, R95)",
     7.5),
    ("p", "**Summary of results:** WSTG **45/45**; ZAP **0 High** and no injection finding (1 Medium and 3 Low "
          "fixed, the rest explained); sqlmap **not injectable**; pip-audit **0 known CVEs**; Trivy **0** fixable "
          "HIGH/CRITICAL except R95; axe **0 violations** on 18 pages; Lynis index **60 → 86** with 0 warnings; "
          "**301 tests** pass in CI. Findings accepted with reasons rather than fixed: htmx's `eval` (disabled by "
          "`allowEval: false` and a CSP without `unsafe-eval`, R98); proxy disclosure (no product or version is "
          "shown); and the user's own session IP on the account-security page (that is the page's purpose)."),
    ("img", EV / "phase11" / "01-alerts-firing.png", "Detection proven: Grafana alerts firing during the Phase 11 "
                                                     "attack drill (brute force, denials, malware, WAF hits)", 5.6),

    ("h2", "5.3 Residual Risk Analysis"),
    ("bl", "Post-Mitigation Risk Posture",
     "After controls, the register has **0 Critical, 0 High, 26 Medium and 75 Low** risks (Figure 1). The "
     "Medium residual risks fall into three groups, and each is formally accepted by its owner until the "
     "roadmap item that reduces it (Table 13):"),
    ("table", ["Group", "Risks (residual score)", "Why it remains", "Acceptance / next step"],
     [["People and identity", "R5 (8), R1 (6), R31 (6), R41 (6), R36 (6)",
       "Real-time phishing can relay a TOTP code; social engineering of the helpdesk; staff error",
       "Accepted by the Security Officer; FIDO2 keys for privileged staff, phishing simulations (Phase 3)"],
      ["Software and zero-days", "R2 (5), R39 (8), R9 (6), R4 (6), R15 (5), R85 (6)",
       "Impact stays high (5) even when likelihood is 1-2; a new page or a zero-day can reopen a hole",
       "Accepted by the Developer; CI gates, access-matrix tests, Dependabot, alerting"],
      ["Infrastructure and prototype", "R57 (8), R63 (8), R91 (8), R55, R56, R8, R10, R14, R42, R43, R44, R90, R99, R25, R59 (5-6)",
       "Single laptop and single site; backups on the laptop disk; quick-tunnel limits; network redesign not yet funded",
       "Accepted by the System Administrator for the coursework; closed by roadmap Phases 1-2"]],
     [1.15, 1.75, 1.95, 1.75], "Residual Medium risks and their formal acceptance", 8.5),
    ("p", "**Justification.** Every remaining Medium risk either has an impact that no control can lower (a "
          "breach of grades is always severe, so only likelihood can fall), or needs capital investment that "
          "the roadmap schedules. The university's risk appetite set in the methodology accepts Medium risks "
          "with an owner and a review date, and no Critical or High risk remains. The register is reviewed every "
          "quarter and after any incident."),
]
