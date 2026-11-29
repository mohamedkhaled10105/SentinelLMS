# Phases 7 and 8 verification evidence (30 November 2026)

Communication, attendance and advising (Phase 7), and the privacy module (Phase 8). This covers proposal
Section 2.2 (roles), 2.4 (permission matrix: announcements, forums, messages, attendance, advising,
privacy requests), 3 (communication and privacy tables), 5.2 (rate limits on messages, nh3 for forum
text) and 7 (consent, data-subject rights, retention, breach handling, DPO). Phase 8 also covers the
report template's "72-hour breach notification readiness" (Section 1.3).

## Design summary

### Phase 7
- **Announcements.** Only the Lecturer of the offering posts them (`announcement.create`). Enrolled
  students and the course staff read them. The text is cleaned with nh3 on save and on display.
  Students who have given the optional `email_alerts` consent get a short e-mail through Celery. The
  e-mail carries no announcement text.
- **Forums.** The offering's students, TAs and Lecturer can post (`forum.post`), up to 20 posts per hour.
  Only the Lecturer moderates (`forum.moderate`, as in the proposal's matrix). Hiding needs a reason,
  is audited, and **never deletes**: the post stays as evidence, for example in a harassment case.
- **Private messages.** Plain text, auto-escaped, 30 per hour (proposal 5.2).
  - Recipients come only from the sender's *contacts*: people they share an offering with, plus their
    advisor or advisees. There is no searchable directory, so the form cannot be used to enumerate
    accounts.
  - Only the sender and the recipient can open a message. For anyone else, the System Administrator
    included, the URL returns 404.
  - The audit log records the sender, recipient, time and IP, never the content (risk R26).
- **Attendance.**
  - The Lecturer or TA records a session for **enrolled students only**; future dates are refused.
  - A correction soft-deletes the old record and audits both values, so the history cannot be quietly
    rewritten.
  - Students see their own percentage. Excused absences are not counted, and anything below 75% is
    flagged, matching the module's own attendance rule.
- **Advising.**
  - `advising_links` follows the Advisor role grants automatically, the same way `course_staff`
    follows Lecturer/TA grants.
  - The advisor sees an advisee's enrolments, attendance and **released** grades only.
  - Advising notes are a new Fernet-encrypted column (migration `attendance.0002` encrypts any existing
    text). Notes are audited without their content.

### Phase 8
- **Privacy notice v2026-12.**
  - Lists each purpose with its legal basis, who can see what, and retention periods.
  - States PDPL/UK GDPR rights, includes a **FERPA education-records section**, and promises the
    72-hour breach notification.
  - Changing the version re-prompts every user at their next sign-in (Phase 2 middleware).
- **Consent.**
  - Optional purposes (e-mail alerts) can be given and withdrawn with one click.
  - Withdrawal sets `withdrawn_at`, so the history is kept, and takes effect at once.
  - The core LMS does not rely on consent: its basis is the contract or legal obligation, and the
    notice says so.
- **Data-subject requests (DSRs)**
  - Types: access, rectify, erase, object. Every account can make one (`privacy.request_own` is now
    self-service), and only one open request per type.
  - **Due in 30 days**: the strictest of UK GDPR's one month, PDPL, and FERPA's 45 days.
  - The DPO queue sorts by deadline and flags overdue requests.
  - **The DPO cannot handle their own request** (separation of duties). A rejection needs a reason.
- **Access = export.**
  - Completing an access request makes Celery build a ZIP: `data.json` plus the person's submission
    files.
  - `data.json` covers the profile (decrypted for the owner), enrolments, released grades, submissions,
    attendance, advising notes about them, messages, forum posts, consents and their own activity log.
  - The file has a random name, mode 0600, and is outside the web root.
  - Only the requester can download it, and only after entering a **fresh authenticator code**
    (step-up). The response is an attachment with `no-store`. Both successful and failed attempts are
    audited, and the file is deleted after 7 days.
- **Erasure = anonymisation where the law requires records to be kept.**
  - Removed: name, e-mail, national ID and phone. Also: sessions are ended, MFA devices and recovery
    codes are deleted, the password becomes unusable, the account is deactivated, and the bodies of
    messages they sent are blanked.
  - Kept: grades, grade changes and attendance (GDPR Art. 17(3)(b) legal obligation; FERPA records).
    The audit log is also kept (Egypt Law 175/2018).
- **Retention (storage limitation).**
  - Runs nightly from Celery beat, or by hand with `manage.py retention --dry-run`.
  - Deletes submission files and rows one year after the offering's term ended, once the grade sheet is
    locked. Grades are kept.
  - Also deletes expired exports, and messages that both people removed more than 30 days ago.
  - Every real run is audited.
- **Personal-data breach register** (new table `personal_data_breaches`, the 37th; an addition beyond
  the proposal's 36, recorded as a deviation in the report).
  - Holds every breach, including ones that need no notification (UK GDPR Art. 33(5)).
  - The deadline is detection + 72 h. The DPO and Security Officer are e-mailed when a breach is
    recorded, and again by an hourly task when 24 h or less remain.
  - Closing a breach requires the DPO's recorded decision, enforced by both the form and a DB constraint.
  - Permission: new `privacy.manage_breaches` for the DPO and Security Officer.

## A defect found by the tests

`announcement.read` is a self-service permission held by every role. On a **global** role (System
Administrator, Security Officer, DPO), that let the holder read announcements of every course. The new
test `test_lecturer_announces_students_in_scope_read_and_script_is_removed` caught it. The fix: reading
announcements now also requires `offering.read` on the course. This is the same class of defect as R39 (a
new page forgetting the scope); the default-deny tests per role caught it before release.

## Automated tests: 21 new, 279 in total, all passing

| Area | What the tests prove |
|---|---|
| Announcements | Only the Lecturer posts; enrolled students and staff read; another course's student, another course's Lecturer and the System Administrator are refused; `<script>` removed; e-mail only to consenting students and without the text |
| Forums | Students of the course post; outsiders refused; the TA cannot moderate; the Lecturer hides with a reason; hidden post kept but not shown to students; locked thread takes no replies; posts rate-limited |
| Messages | Contacts are classmates, course staff and advisor only; outsiders not even offered; only sender and recipient can open it (404 for others, the System Administrator included); audit has the recipient, not the body; rate limit |
| Attendance | TA and Lecturer record; students and other courses refused; a correction keeps the old record and audits from/to; future dates and non-enrolled students refused; 75% flag and excused-absence rule; students cannot open the staff sheet |
| Advising | Advisor grant creates the link; advisor sees released grades only, never drafts; other students refused; notes encrypted at rest (raw SQL shows ciphertext) and not in the audit log |
| Notice and consent | FERPA and 72 h text present; give and withdraw consent changes the e-mail list; unknown purpose 404; a new notice version re-prompts |
| Requests | Due in 30 days; staff can make them; one open request per type; only the DPO handles them, never their own; rejection needs a reason |
| Export | Built on completion; another user gets 404; wrong code refused and audited; fresh code downloads a ZIP containing the profile, enrolments and messages; `no-store` |
| Erasure | Account anonymised and unusable; MFA removed; grades kept; sent messages blanked; audited |
| Retention | Dry run counts without deleting; real run deletes only the old, locked submissions and doubly hidden old messages; expired exports deleted |
| Breaches | Only the DPO and Security Officer; deadline = detection + 72 h; DPO e-mailed when recorded; hourly task warns once when under 24 h; closing without a decision refused; "unlikely risk" breaches need no notification |
| Schema | 36 proposal tables plus `personal_data_breaches`, all with UUID keys and timestamps |

## Live check (dev stack through Nginx + ModSecurity, real Celery worker)

| Step | Result |
|---|---|
| Migrations `attendance.0002`, `privacy.0002`, `rbac.0005` applied by `lms_migrate` | PASS |
| Student's course page shows Announcements and Forum; announcement readable | PASS |
| Moderated post hidden from students, visible to the Lecturer with "Hidden by" | PASS |
| Message recipient list = advisor, Lecturer, classmate, TA (no one from other courses) | PASS |
| System Administrator opens the message URL: 404 | PASS |
| Attendance sheet: Mona 40% flagged below 75%; Yara 100% | PASS |
| Advisor page: enrolments, attendance, released grades, encrypted notes | PASS |
| Student of another course: forum 403, logged as a denied `forum.post` | PASS |
| Access request completed by the DPO; Celery worker built the ZIP; student downloaded it with a fresh TOTP code. Contents: `data.json`, `README.txt` and the three submitted PDFs | PASS |
| Breach recorded 30 h ago: deadline 72 h after detection shown; Registrar refused (403) | PASS |
| `manage.py retention --dry-run` on the dev data: nothing due (all terms current) | PASS |

## Static analysis

| Check | Result |
|---|---|
| Ruff (`ruff check .`), Bandit `-ll` | Clean |
| Semgrep (p/django, p/python, p/secrets, custom rules) | 0 findings. One false positive suppressed with a reason: the CSRF rule cannot see the token in the attendance form because the form is longer than the rule's match window. The token is present. |
| `makemigrations --check` | No changes |
| Template test (no inline style/script/handlers) | Passes for all new templates |
