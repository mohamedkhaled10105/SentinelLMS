# Evidence screenshots

One folder per phase. Files are numbered in report order. Captions below are ready to paste under
each figure in the final report (Phase 14). Written test evidence is in `docs/testing/`.

Never include real passwords, QR codes or recovery codes of a working account (use a throwaway
test account and redact them), or a real personal e-mail address.

## phase2/ (identity, 20 Nov 2026)

| File | Caption |
|---|---|
| `01-generic-login-error.png` | Login failure shows one generic message for a wrong password and for an unknown ID, so attackers cannot tell which university IDs exist. |
| `02-mfa-code-page.png` | After a correct password the user is still not signed in (note "Sign in" at the top right); a 6-digit TOTP code from the authenticator app is required. |
| `02b-mfa-setup-qr.png` | MFA enrolment page. The QR code is redacted because it contains the TOTP shared secret (throwaway account QRDEMO1). |
| `03-code-rejected.png` | An invalid or already-used TOTP code is rejected with a generic message; the attempt is recorded as a security event and further attempts are throttled. |
| `04-lockout-page.png` | After 5 failed attempts sign-in is paused for 15 minutes (django-axes). Unknown IDs are locked the same way, so the lockout does not reveal which accounts exist. Each attempt and the lockout are recorded as security events. |
| `05-account-security.png` | Account security page: previous sign-in, MFA status, recovery codes left, idle timeout and active sessions, with the option to sign out all other sessions. |
| `06-mailpit-alerts.png` | Security e-mails captured by Mailpit in development: account invitations and automatic alerts for password changes and MFA enrolment. Alerts contain no codes, passwords or secrets. |
| `07-used-reset-link.png` | A password link that was already used, or is older than 30 minutes, is rejected, so a leaked e-mail cannot be used to take over the account. |
| `08-ci-green.png` | GitHub Actions CI for the Phase 2 commit: static analysis (Ruff, Bandit, Semgrep), dependency audit (pip-audit), 155 tests on PostgreSQL and container scanning (Trivy) all pass. |

## phase3/ (roles and permissions, 25 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase3` (headless browser, DEMO-* accounts
from `manage.py seed_demo`), so they can be re-taken identically after any change.

| File | Caption |
|---|---|
| `01-awareness-page.png` | Security-awareness page (phishing, passwords and MFA, student data, reporting) that every staff member must acknowledge before their roles activate. |
| `02-my-roles-inactive.png` | A newly granted Lecturer role stays inactive until the security-awareness page has been read. |
| `03-access-denied.png` | Default deny: a student opening the helpdesk console gets a generic "Access denied" page with a reference ID. |
| `04-security-events.png` | Security console: refused requests appear as "Permission denied" events with account and IP, alongside logins from new devices and privileged role grants. |
| `05-role-granted.png` | The System Administrator grants a Lecturer role scoped to one course offering, with a mandatory reason; every grant shows who granted it. |
| `06-role-refused-out-of-scope.png` | Separation of duties and scope: the Head of Computer Science is refused when trying to assign a lecturer to an Accounting course. |
| `07-helpdesk-identity-check.png` | Helpdesk console: account status only (no grades or content); resetting two-step verification requires a recorded identity check and a reason. |
| `08-audit-log.png` | Hash-chained audit log (read-only): every login, lookup, role grant and refused action ("denied") with actor, IP and row hash. |

## phase4/ (courses and content, 28 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase4`.

| File | Caption |
|---|---|
| `01-my-courses-student.png` | A student's *My courses* lists only the offerings they are enrolled in (scoped RBAC). |
| `02-course-student-view.png` | The student's view of KH6000CMD: read-only, and the "Week 12: Exam revision" module is absent because its release date has not arrived (enforced on the server). |
| `03-course-lecturer-view.png` | The Lecturer's view of the same course: editing controls, the class list, and the unreleased module marked "Hidden from students until ...". |
| `04-xss-attempt-input.png` | A stored-XSS attempt typed into a course text page (script tag, event handlers, `javascript:` link). |
| `05-xss-attempt-blocked-by-waf.png` | The ModSecurity CRS web application firewall blocks the submission before it reaches Django, with a reference ID for the helpdesk. Anything subtler would still be removed by the nh3 allow-list on save and on display (automated tests). |
| `06-course-proposed-by-hod.png` | The Head of Department proposes a new course; it stays a draft "Waiting for the Dean" (separation of duties). |
| `07-course-approval-dean.png` | The Dean of the faculty sees the draft with an Approve button; nobody else can approve it. |
| `08-enrolments-registrar.png` | The Registrar manages enrolments; withdrawing a student requires a reason, and every change is written to the audit log. |

## phase5/ (secure uploads and malware scanning, 28 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase5` against the real ClamAV container.

| File | Caption |
|---|---|
| `01-upload-form.png` | Upload form: allowed types, 25 MB limit, and the warning that every file is checked by content and scanned before release. |
| `02-renamed-exe-refused.png` | A Windows program renamed `notes.pdf` is refused: the type is read from the file's bytes (libmagic detects `application/x-dosexec`), not from its name. |
| `03-scan-results.png` | ClamAV results: the PDF is "Scanned: clean" and downloadable; the EICAR test virus is "Blocked: malware detected", deleted from quarantine and cannot be downloaded. |
| `04-malware-security-event.png` | Security console: "Malware detected in upload" recorded as a critical security event against the uploading account. |
| `05-malware-alert-email.png` | The automatic alert e-mail to the Information Security Officer (captured by Mailpit in development): signature, uploader and SHA-256, with no file content. |

## phase6/ (assessments and grade workflow, 29 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase6` (seven demo accounts, one run).

| File | Caption |
|---|---|
| `01-submission-receipt.png` | A student's submission: time set by the server, file scanned clean, SHA-256 fingerprint and a receipt code signed by SentinelLMS. |
| `02-receipt-valid.png` | The receipt verifies: student, assignment, server time and file fingerprint, confirmed by the signature and the stored submission. |
| `03-receipt-tampered.png` | The same receipt with one character changed is rejected, so a receipt cannot be forged or edited. |
| `04-ta-draft-no-release.png` | The Teaching Assistant drafts a grade; there is no release button for a TA (separation of duties), and drafts are invisible to the student. |
| `05-student-sees-released-grade.png` | Only after the Lecturer releases it does the student see the grade and feedback, and only their own. |
| `06-grade-sheet-locked.png` | The Examinations Officer locks a sheet the Head of Department approved; the page shows counts only, never marks. |
| `07-registrar-approves-change.png` | A change to a locked grade: requested by the Lecturer with a reason, endorsed by the Head of Department, waiting for the Registrar's approval. |
| `08-audit-grade-workflow.png` | The hash-chained audit log records every step: submission, receipt checks, draft, release, sheet approval, lock, change request, endorsement and approval. |
| `09-quiz-attempt.png` | A quiz attempt: only questions and options reach the browser (no answers), and the deadline is kept on the server. |

## phase7/ (communication, attendance and advising, 30 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase7` (eight demo accounts, one run).

| File | Caption |
|---|---|
| `01-course-page-links.png` | A student's course page: Announcements, Forum and the latest announcement appear only because the student is enrolled. |
| `02-announcement-student.png` | The Lecturer's announcement as the student sees it; formatting kept, anything else removed by the nh3 allow-list. |
| `03-forum-student-view.png` | Forum thread for a student: a post the Lecturer hid shows only "hidden by a moderator". |
| `04-forum-moderator-view.png` | The same thread for the Lecturer: the hidden post is kept as evidence, with who hid it; Hide needs a reason (audited). |
| `05-compose-contacts-only.png` | New message: the recipient list holds only people the student shares a course with, plus their advisor. No directory, so no account enumeration. |
| `06-message-recipient.png` | The Lecturer reads the message. Plain text only, auto-escaped. |
| `07-message-sysadmin-404.png` | The System Administrator opens the same message URL: 404, so even its existence is hidden. Taken in development (DEBUG on), which is why Django lists its URL patterns; production has DEBUG off and shows a plain 404 page. |
| `08-attendance-sheet.png` | Attendance sheet: the Lecturer records a session for enrolled students only; Mona is flagged below 75% (excused absences not counted). |
| `09-my-attendance.png` | The student's own attendance summary. |
| `10-advisor-advisee.png` | The Academic Advisor sees their advisee's enrolments, attendance and released grades only (never drafts) and writes notes stored encrypted. |
| `11-forum-other-course-403.png` | A student of another course is refused the forum (403, logged). |
| `12-audit-message-and-denial.png` | Audit log: `message.send` (recipient recorded, never the body), the refused `forum.post`, and the advising-notes update. |

## phase8/ (privacy: consent, data-subject requests, breach register, 30 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase8`.

| File | Caption |
|---|---|
| `01-privacy-notice-ferpa.png` | Privacy notice v2026-12: purposes and legal bases, retention, rights under PDPL/UK GDPR, the FERPA education-records section, and the 72-hour breach promise. Accepted at first sign-in and again whenever the version changes. |
| `02-my-privacy-consent-and-request.png` | My privacy: optional e-mail alerts switched on (withdrawable with one click), an access request due in 30 days, and the full consent history by notice version. |
| `03-dpo-queue.png` | The DPO's queue of open requests, ordered by deadline, with overdue flags. |
| `04-dpo-request-detail.png` | Handling an access request; the DPO records what was done. Completing it prepares a ZIP of the person's data. |
| `05-export-step-up.png` | The student must enter a fresh authenticator code to download the copy, even while signed in; the file is sent once, never cached, and deleted after 7 days. |
| `06-breach-register.png` | Breach register: every breach recorded, with the 72-hour notification deadline. |
| `07-breach-72h-deadline.png` | A breach 30 hours old: the deadline warning, containment, and the fields for the authority and people notifications and the DPO's decision. |
| `08-breach-register-registrar-403.png` | The Registrar is refused the breach register (only the DPO and the Security Officer). |
| `09-audit-privacy.png` | Audit log: consent, request, export and breach steps. |

## phase9/ (reports, transcripts, exam timetable, 30 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase9`. The 2025 Networks cohort (DEMO-C01..C08) are seeded accounts that cannot sign in.

| File | Caption |
|---|---|
| `01-institution-dashboard.png` | Executive dashboard per faculty, read through the `lms_readonly` connection. Business has under 5 students, so its figures are suppressed ("<5", hidden). |
| `02-executive-transcripts-403.png` | The Executive cannot open individual records (transcripts): 403. |
| `03-faculty-report.png` | The Dean's report for their own faculty, by department and by offering, with courses awaiting approval. |
| `04-qa-course-specs.png` | QA: approved courses with their assessment pattern; no student data. |
| `05-qa-anonymised-results.png` | QA anonymised results: keyed pseudonyms per offering, no names or IDs. |
| `06-transcript-issued.png` | The Registrar issues a transcript (locked marks only) and gets a signed verification code. |
| `07-transcript-verified-public.png` | Anyone can verify the code without signing in: "Genuine transcript". |
| `08-transcript-tampered.png` | The same code with one change is rejected. |
| `09-exam-timetable.png` | Examinations Officer: exam and resit sessions with candidate counts; clashes are refused. |
| `10-my-exams-with-resit.png` | A student with a failed final mark (36%) sees the exam and the resit. |
| `11-my-exams-no-resit.png` | A student who passed (72%) sees only the exam. |

## phase11/ (central logging and alerts, 30 Nov 2026)

Taken automatically by `scripts/screenshots/shoot.py phase11` after a live drill. `shoot.py drill` and `shoot.py brute` sent failed logins, attack probes and a permission-denial burst, and signed a privileged account in from a new browser. On the server side, a privileged role was granted, and an audit row was altered as superuser, detected, then restored. Nginx was stopped for 11 minutes to produce the log-gap alert.

| File | Caption |
|---|---|
| `01-alerts-firing.png` | Grafana alert list during the drill: the firing alerts, each labelled with its MITRE ATT&CK technique. |
| `02-all-alert-rules.png` | All ten provisioned alert rules (proposal 5.7), defined as code in `scripts/gen_grafana.py`. |
| `03-security-dashboard.png` | Captured before the panels finished loading, so the page is empty. The panels are defined in `scripts/gen_grafana.py`; the alerts are shown in `01-alerts-firing.png`. |
| `04-alert-emails.png` | The alert e-mails delivered to the Security Officer (Mailpit in development; Brevo in production). |
| `05-alert-email-detail.png` | One alert e-mail: summary, description, ATT&CK technique and the runbook link. |
| `06-user-new-device-email.png` | The user's own "New sign-in to your SentinelLMS account" e-mail, with the device, IP address and time (Mailpit in development). |

## phase12/ (VM hardening, encryption at rest, backups, 30 Nov 2026)

Text evidence collected on the VM over SSH.

| File | Caption |
|---|---|
| `lynis-before.dat.txt` | Lynis 3.0.9 report before hardening: hardening index **60**, 1 warning (pending security updates). |
| `lynis-after.dat.txt` | Lynis report after `scripts/vm/harden.sh`: hardening index **86**, no warnings (proposal target 80+). |
| `vm-checks.txt` | UFW policy; LUKS2 data disk (aes-xts-plain64, Argon2id) with the database, file store, exports and Loki bound to it; effective SSH settings; Fail2ban jail; auditd rules loaded; AIDE database; timers; first backup and restore test; Docker daemon defaults; kernel settings; containers; host log sources in Loki; CrowdSec bouncer and scenarios. |

## phase13/ (security testing and remediation, 30 Nov 2026)

Active tools ran against the production image with demo data (`compose.scan.yaml`); the public site got only non-destructive checks. Session cookies are redacted. Summary and test cases: `docs/testing/phase13-security-testing.md`.

| File | Caption |
|---|---|
| `wstg-results.md` | 45 scripted OWASP WSTG checks (authentication, sessions, IDOR, privilege escalation, XSS, CSRF, headers, methods, errors, open redirect): **45/45 pass**. |
| `zap-baseline-student.html` / `.json` | ZAP passive scan signed in as a student (password + TOTP), before the fixes: CORS `*` on static files, missing COEP. |
| `zap-full-student.html` / `.json` | ZAP authenticated active scan (injection, XSS, traversal and more): no High findings, no injection. |
| `zap-baseline-student-after.html` / `.json` | The same passive scan after the fixes: the CORS and COEP/CORP findings are gone. |
| `sqlmap.txt` | sqlmap through Nginx + ModSecurity and straight to Django: not injectable either way; the WAF refused 1,557 probes. |
| `nikto.txt` | Nikto against the WAF: no server banner, no default files. |
| `testssl-origin.txt` | testssl.sh at the origin Nginx: TLS 1.2 and 1.3 only, no known TLS weaknesses. |
| `nmap.txt` | Nmap: laptop Wi-Fi exposure, and segmentation between the edge, app and data networks. |
| `axe-results.md` | axe-core WCAG 2.2 AA on 18 pages for five roles: 0 violations. |
| `pip-audit.txt` | Python dependencies: no known vulnerabilities. |
| `trivy.txt` | Trivy scan of every image, before and after remediation. |
| `public-checks.txt` | Production VM through the quick tunnel: Nmap (only Cloudflare's front ports; VM listens only on SSH), testssl.sh at Cloudflare's shared edge (TLS 1.0/1.1 still offered there, finding F-01). |

## ui/ (interface restyle, 1 Dec 2026)

Taken by `scripts/screenshots/shoot.py ui` on the development stack. The restyle changed only templates and one stylesheet: no inline styles or scripts (the CSP and the template test still hold), icons from a 29-icon Bootstrap Icons sprite served from our own origin, and axe-core still finds **0 WCAG 2.2 AA violations** on 18 pages (`axe-results.md`).

| File | Caption |
|---|---|
| `01-sign-in.png` | Sign-in page: centred card, reminder that every account uses two-step verification. |
| `02-home-stu1.png` | Student home page: only the Learning, Records, Communication and Account cards. |
| `03-home-lect.png` | Lecturer home page: teaching links appear, student-only links do not. |
| `04-home-dpo.png` | Data Protection Officer: data-subject requests and the breach register. |
| `05-home-secoff.png` | Security Officer: security console and the breach register; "Security" in the top bar. |
| `06-home-admin.png` | System Administrator: role assignments, but no academic data. |
| `07-course-page-student.png` | A course page with the new top bar ("Courses" highlighted). |
| `axe-results.md` | Accessibility re-check after the restyle: 0 violations. |
