# Phase 6 verification evidence (29 November 2026)

Assignments, submissions, quizzes and the grade workflow, against proposal Section 2.4
(permission matrix: assignments and quizzes, submissions, grades draft/release, change after lock),
the separation-of-duties rule in Section 2.1 ("a TA grades but cannot release grades... only the
Registrar can change a locked one"), Section 3 (assessment tables) and 5.2 (deadlines, quiz timers
and grade states enforced on the server; rate limits on submissions; signed tokens and submission
hashes).

## Design summary

- **Assignments.** The Lecturer creates, edits and deletes them (`assessment.manage`); TAs,
  students and the Head of Department read them. An assignment with submissions or grades cannot
  be deleted, and a locked one cannot be edited.
- **Submissions.** Students upload through the Phase 5 pipeline (content type, 25 MB, quarantine,
  ClamAV). The server sets `submitted_at` and `is_late`; after the late deadline submission is
  closed. A resubmission soft-deletes the earlier one, so the history is kept. 10 submissions per
  student per hour. Every submission and every download of one is audited (`submission.create`,
  `submission.download`).
- **Signed receipts.** The student gets a receipt signed with HMAC (Django `signing`, the server's
  secret key, its own salt) holding the submission ID, student, SHA-256 of the file, server time
  and late flag. Verification checks the signature **and** that it matches the stored submission,
  and is confirmed only to the owner or staff in scope.
- **Quizzes.** Single, multiple-choice and short-answer questions. Correct answers stay on the
  server; the attempt page sends only text and options. The server sets each attempt's deadline
  (time limit, capped at the closing time). Answers arriving after it (30 s grace) are discarded
  and the attempt scores 0. The opening window and attempt limit are enforced. Questions are frozen
  after the first attempt.
- **Grade workflow** (each step a separate permission, checked against the course's scope):
  1. *Draft*: TA or Lecturer (`grade.draft`); scores 0 to the maximum; invisible to students.
     Quiz scores are imported as drafts (best attempt).
  2. *Release*: Lecturer only (`grade.release`). Changing a released grade needs a reason and adds
     a row to the insert-only `grade_changes`.
  3. *Sheet approval*: Head of Department (`grade_sheet.approve`), only when nothing is in draft.
  4. *Lock*: Examinations Officer (`grade_sheet.lock`), only after approval. Their page shows
     counts, not marks.
  5. *Change after lock*: Lecturer requests (`grade_change.request`), Head of Department endorses
     (`grade_change.endorse`), Registrar approves (`grade_change.approve`). Nobody endorses or
     approves their own request: the services refuse it and **database constraints** enforce it
     too (`grades_no_self_endorsement`, `grade_changes_no_self_approval`). The pending request
     waits on the grade (new columns), because `grade_changes` cannot be updated; only the
     approved change is written there.
- **Schema.** Migration `assessments.0003` adds grade-sheet approval/lock columns to assignments
  and quizzes and pending-change columns to grades, plus two CHECK constraints. Still 36 tables.

## Automated tests: 17 new for Phase 6, 258 in total, all passing

| Area | What the tests prove |
|---|---|
| Assignments | Only the Lecturer creates them; TA, student and HoD refused; audited |
| Receipts | Issued on submission; verified; one changed character fails; another student cannot verify someone else's receipt |
| Deadlines | Late submissions flagged; after the late deadline submission is refused; resubmission keeps the earlier one |
| Rate limit | Submissions beyond the hourly limit refused |
| Downloads | Student (own), TA, Lecturer, HoD allowed; other student, Registrar, Examinations Officer and another course's Lecturer refused; each download audited |
| Workflow | Draft invisible to the student; TA cannot release; released grade change needs a reason and is kept in history; Lecturer cannot approve or lock; HoD approves; Examinations Officer locks; no direct edits after lock; request, endorse, approve in order (HoD cannot approve, Lecturer cannot endorse, approval before endorsement refused); all steps audited |
| History | `grade_changes` cannot be updated, even by the application |
| Self-approval | Requester cannot endorse; requester or endorser cannot approve |
| Limits | Score above the maximum refused; sheet cannot be locked before approval |
| Privacy | Examinations Officer sees counts, not marks, and cannot open the gradebook |
| Quizzes | Correct answers never in the student's pages; server-side marking (partial credit across questions); one attempt only; answers after the deadline discarded; another student cannot open an attempt; closed quiz cannot start; best scores import as drafts |
| Templates | No template contains inline `style=`, `<style>`, inline `<script>` or `on...=` handlers (the CSP would block them silently) |

## Bugs found while building

| Bug | Found by | Fix |
|---|---|---|
| Inline `style=` widths on new forms were silently ignored (CSP has no `unsafe-inline`), so gradebook inputs stretched | Screenshot review | CSS helper classes; new regression test for inline styles/scripts in every template |
| Radio buttons were drawn as text boxes (the form CSS excluded only checkboxes) | Screenshot review | Exclude radios; lower the base rule's specificity with `:where()` |
| After editing the CSS the browser refused the stylesheet: the SRI tag caches file hashes per process | Screenshot review | Development only (production images are rebuilt); restart `web` after CSS changes |

## Live check (dev stack through Nginx + ModSecurity, real ClamAV)

| Step | Result |
|---|---|
| Lecturer creates an assignment through the page | PASS |
| Student submits a PDF; scanned clean; receipt shown with SHA-256 | PASS |
| Receipt verifies; the same receipt with one character changed is rejected | PASS |
| TA drafts 64/100 (no release button for the TA) | PASS |
| Lecturer releases; the student's *My grades* shows it | PASS |
| HoD approves the sheet; Examinations Officer locks it (counts only) | PASS |
| Lecturer requests 68 with a reason; HoD endorses; Registrar approves | PASS |
| Audit log shows submission, receipt checks, draft, release, approve, lock, request, endorse, approve | PASS |
| Quiz attempt page: questions and options only, server deadline displayed | PASS |

## Static analysis

| Check | Result |
|---|---|
| Ruff, Bandit `-ll` | Clean |
| Semgrep (p/django, p/python, p/secrets, custom rules) | 0 findings |
| `makemigrations --check` | No changes after `assessments.0003` |

## Not in this phase

Transcripts (Registrar), exam timetables and resit periods (Examinations Officer) are delivered with
the reports in Phase 9.
