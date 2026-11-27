# Phases 4 and 5 verification evidence (27-28 November 2026)

Courses and content (Phase 4) and secure file uploads with ClamAV (Phase 5), against proposal
Section 2.2 (role catalogue), 2.4 (permission matrix), Section 3 (courses and content tables) and
5.2 (file uploads).

## Design summary

- **Courses.** *My courses* lists only the offerings in the user's scope (`offering_filter`):
  enrolled offerings for students, taught offerings for Lecturers/TAs, the department for the Head
  of Department, the faculty for the Dean. A Head of Department proposes a course as a draft
  (new permission `course.propose`); only the Dean of that faculty can approve it; offerings can be
  created only for approved courses (separation of duties).
- **Teaching staff list.** `course_staff` is kept in step with Lecturer/TA grants automatically
  on every grant and revocation, so the list can never disagree with the access rules.
- **Enrolments.** The Registrar enrols and withdraws students (a reason is required); Lecturers,
  TAs and the Head of Department can read the class list; students cannot. Every change is
  audited (`enrolment.create`, `enrolment.withdraw`).
- **Content.** Modules with an optional release date, holding text pages, https links and files.
  Lecturer: add/edit/delete; TA: add/edit only; everyone else read-only (proposal 2.4). The release
  date is enforced on the server for the course page, the text page and the download.
- **XSS.** Text pages are cleaned with an `nh3` allow-list when saved **and again when displayed**
  (the only `mark_safe` in the code base, justified for Semgrep). Links must be `https://` with no
  user name or password.
- **Uploads (5.2).**
  1. Extension allow-list (pdf, docx, pptx, xlsx, txt, csv, png, jpg, zip).
  2. The real type is read from the bytes with libmagic and must match the extension (a renamed
     `.exe` is refused); Office files are accepted only if the ZIP holds `[Content_Types].xml`.
  3. 25 MB limit in three places: Nginx (`client_max_body_size`), Django (streamed count), and a
     database CHECK constraint.
  4. Random 43-character storage name, written with `O_EXCL` and mode 0640 into
     `/srv/filestore/quarantine/` (a Docker volume outside the code and the web root). The
     original name is sanitised and used for display only.
  5. A Celery task streams the file to clamd (INSTREAM over TCP, standard-library client).
     *Clean*: moved atomically to `clean/` and released. *Infected*: bytes deleted, status
     `infected`, critical security event, audit entry, e-mail to every Security Officer.
     *Scanner down*: retried with back-off, then `error`; the file is never released (fail closed).
  6. Downloads only through an authorised view: the same scope check as the course page, only
     `clean` files, always `Content-Disposition: attachment`, `nosniff`, `Cache-Control:
     no-store` and `Content-Security-Policy: sandbox; default-src 'none'`. Each download is
     audited (`file.download`).
- **ClamAV on a 3 GB VM.** `ConcurrentDatabaseReload no` and freshclam `TestDatabases no`, so the
  signature database is never held twice; 1.5 GB limit; signatures kept in a volume. Measured
  ~980 MB in use. Always on in production; opt-in (`--profile scan`) on Docker Desktop.
- **Nginx error pages.** The WAF block (403), upload too large (413), rate limit (429) and app
  down (502-504) now show short SentinelLMS pages with the request ID, instead of the default
  page that named the server software.

## Automated tests: 37 new, 240 in total, all passing

| Area | What the tests prove |
|---|---|
| Scope | Students see only enrolled courses; a withdrawn student loses access; another course's Lecturer is refused; refusals logged |
| Matrix | Lecturer adds and deletes; TA adds but cannot delete; student cannot add or edit |
| Approval | HoD proposes, cannot approve their own course; Dean approves only in their faculty; no offering for a draft course; HoD cannot propose in another department |
| Enrolments | Registrar enrols, withdraws (audited in order) and re-enrols; only Student accounts can be enrolled; Lecturer reads but cannot change; student cannot see the class list |
| Staff list | Follows TA and Lecturer grants and revocations |
| Release dates | Unreleased module invisible to students and its page refused; staff see it marked "hidden until" |
| XSS | Script, event handlers, `javascript:` links, images and styles removed on save; a body altered directly in the database is cleaned again on display |
| Links | `javascript:`, `http:`, `data:` and credentials-in-URL refused |
| Upload validation | `.exe`, `.exe` renamed to `.pdf`, PNG renamed to `.pdf`, empty file, HTML, and oversize files refused with nothing left on disk; path-traversal names neutralised |
| Scanning | Clean file moved out of quarantine and served as an attachment with the sandbox CSP and audited; not downloadable before the scan; students of other courses refused; infected file deleted, critical event, Security Officer e-mailed, never downloadable; scanner outage ends in `error`, not release |
| clamd protocol | INSTREAM framing checked against a fake clamd (clean and infected replies); clamd error replies and an unreachable scanner raise instead of passing |

## Bugs found while building

| Bug | Found by | Fix |
|---|---|---|
| New materials were treated as existing ones, because UUID primary keys exist before saving, so every new text page was refused | Test | Use Django's `_state.adding` instead of `pk` |
| Screenshot script clicked "Sign out" (the first form on every page) | Screenshot run | Target the page's own `.sentinel-form` |
| The WAF block page was Nginx's default "403 Forbidden / nginx" (names the server, no explanation) | Screenshot review | SentinelLMS error pages with the request ID |
| Phase 3 record said 64 permissions; the catalogue had 62 | Recount | Corrected (63 with `course.propose`) |

## Live check (dev stack through Nginx + ModSecurity, real ClamAV 1.5.5)

| Step | Result |
|---|---|
| EICAR string scanned by clamd through the app's client | `infected, Eicar-Test-Signature` |
| Harmless text scanned | clean |
| Browser: Windows program renamed `notes.pdf` uploaded | Refused, "detected: application/x-dosexec" |
| Browser: real PDF uploaded | Scanned clean, released; student downloaded `lab-sheet.pdf` |
| Browser: `eicar.txt` uploaded | "Blocked: malware detected", file deleted |
| Security console | "Malware detected in upload", severity critical, uploader DEMO-LECT |
| Mailpit | Alert to the Security Officer with signature, uploader and SHA-256, no file content |
| Stored-XSS text page submitted | Blocked by ModSecurity CRS (rule 949110) before reaching Django |
| Audit chain after all of the above | Intact (141 rows) |

## Static analysis and configuration

| Check | Result |
|---|---|
| Ruff, Bandit `-ll` | Clean |
| Semgrep (p/django, p/python, p/secrets, custom rules) | 0 findings (one justified `nosemgrep` for the nh3 output) |
| `makemigrations --check` | No changes (the new permission arrives through data migration `rbac.0004`) |
| Database | 15 roles, 63 permissions, 140 role-permission links |

## Known limitations (in the risk register)

- WAF false positives for teaching content that contains code examples (R48): rule exclusions
  for the material editor in Phase 10.
- Daily ClamAV scan of the whole server and the encrypted data disk for the file store: Phase 12.
