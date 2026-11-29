# Phase 9 verification evidence (30 November 2026)

Reports and dashboards, transcripts, exam timetables and resits. This covers proposal Section 2.2 (the
Executive's read-only aggregated dashboards, the Dean's faculty reports, the QA Officer's course
specifications and anonymised results, the Registrar issuing transcripts, and the Examinations Officer's
exam timetables and resit periods) and Section 5.3 ("lms_readonly for reports").

## Design summary

- **Reports run as `lms_readonly`.**
  - A second database connection (`reports`) signs in as the read-only role. Its password is a Docker
    secret mounted only in the app containers.
  - PostgreSQL refuses that role the credential tables, the password hash and the encrypted columns.
    So even a faulty report cannot leak them: the database enforces it, not the code.
  - In tests, the queries run under `SET ROLE lms_readonly` to prove they need nothing more.
- **Small-cell suppression.** Groups under 5 people show "<5", and their pass and attendance rates are
  hidden. The Executive never sees an individual record.
- **Executive dashboard** (per faculty) and **Dean's report** (per department and per course offering,
  their own faculty only).
  - Marks come from released and locked grades only. A missing grade is "not yet assessed", not a zero.
    The pass mark is 40%.
  - CSV export is audited, sent `no-store`, and protected against formula injection: cells starting
    with `= + - @`, tab or CR are prefixed with an apostrophe.
- **QA.**
  - Course specifications: approved courses and their assessment pattern.
  - Anonymised results: students appear as `P-xxxxxxxxxx`, an HMAC keyed per offering. It is stable
    inside one report but cannot be reversed, guessed from an ID, or linked across courses.
  - Cohorts under 5 are refused. Every view is audited.
- **Transcripts (Registrar).**
  - Only **locked** marks appear. A course shows "In progress" until every assessment is locked.
  - Issuing creates a verification code signed with HMAC (`django.core.signing`, its own salt) and is
    audited.
  - The **public** verify page needs no account (for employers and other universities). It shows only
    what the code contains, is limited to 30 checks per IP per hour, and every check is audited.
  - Students see their own unofficial transcript and cannot issue one.
- **Exam timetable** (new table `exam_sessions`: 38 tables in total, an addition beyond the proposal).
  - The Examinations Officer schedules exams (`exam.timetable`) and resits (`exam.resit`).
  - Room clashes and student clashes are refused.
  - Resit candidates are computed from **locked** marks below 40%. Before results are final, nobody is
    eligible.
  - Students see only their own sessions.
- **FERPA §99.32 record-view logging** closes the last gap in the FERPA mapping. Opening the gradebook,
  an advisee page, a transcript or anonymised results writes a `record.view` audit entry.

## Defect found in the live check

On the dev data, the dashboard crashed with a `KeyError`: grades of a **soft-deleted** assessment (old
screenshot runs) were not in the item list. The unit tests had no deleted assessments, so they missed it.
Fix: reports skip grades of deleted assessments. A regression check was added to the dashboard test
(risk R82).

## Automated tests: 11 new, 291 in total, all passing

| Area | What the tests prove |
|---|---|
| Dashboard | Executive only (Dean, QA, Registrar, Lecturer refused); correct counts, pass rate and attendance; bands under 5 shown as "<5"; a 3-student faculty fully suppressed; deleted assessments ignored |
| Read-only role | All report queries succeed under `lms_readonly`; that role is refused `SELECT password_hash FROM users` |
| CSV | Formula cells neutralised (`'=HYPERLINK`); export audited |
| Dean | Own faculty yes; other faculty no; another faculty's Dean refused |
| QA | Pseudonyms only (no names or IDs in the page); pseudonym differs per offering; cohort under 5 suppressed; Lecturer refused; view audited |
| Transcripts | Registrar issues; code verifies without an account; altered code fails; only locked marks; student sees own but cannot issue; other student and Lecturer refused; verify page rate-limited |
| Exams | Room clash and student clash refused; Registrar and Lecturer cannot schedule; resit only for students below 40% after locking, never before; students see only their own sessions |
| Record views | Gradebook and transcript views logged as `record.view` |

## Live check (dev stack, real `lms_readonly` connection)

| Step | Result |
|---|---|
| Executive dashboard loads through the `reports` connection (lms_readonly); Business "<5"/hidden, Engineering 10 students, 80% pass, 90% attendance | PASS |
| Executive refused the transcript page (403) | PASS |
| Dean's faculty report and QA specifications | PASS |
| QA anonymised results for the 2025 Networks cohort: ten pseudonyms, no names | PASS |
| Registrar issues Yara's transcript; the code verifies on the public page without signing in; a changed code is rejected | PASS |
| Timetable: KH6000CMD exam (Hall A) and KH5000CMD resit (Lab 3); Mona (36%) sees the resit, Yara (72%) does not | PASS |

## Static analysis

| Check | Result |
|---|---|
| Ruff (`ruff check .`), Bandit `-ll` | Clean (also fixed three long lines in `shoot.py` from the Phase 7/8 commit that CI would have flagged) |
| Semgrep | 0 findings |
| `makemigrations --check` | No changes after `assessments.0004` |
