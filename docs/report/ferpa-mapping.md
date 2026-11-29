# FERPA mapping (updated after Phase 8, 30 November 2026)

> Draft for the final report. Status column: **Built** = implemented and tested; **Planned** =
> scheduled phase. Finalised after Phase 8 (privacy module); record-view logging and report exports are completed in Phase 9.

## Why FERPA applies to SentinelLMS

The Family Educational Rights and Privacy Act (FERPA, 20 U.S.C. § 1232g; regulations in
34 CFR Part 99) protects the privacy of students' **education records** at institutions that
receive US Department of Education funding. Simpsons University is in Egypt, so its binding laws
are Egypt's Personal Data Protection Law 151/2020 and, for UK-partnered programmes, the UK GDPR.
The coursework brief nevertheless requires FERPA adherence, and FERPA is the most specific of the
three about *education* records, so SentinelLMS treats it as an additional baseline: where FERPA
and PDPL/GDPR overlap, the stricter rule is applied.

**Education records in SentinelLMS** are records directly related to a student and kept by the
university: `grades`, `grade_changes`, `submissions`, `quiz_attempts`, `attendance_records`,
`enrolments`, `advising_links` (notes) and the student's account data in `users`.

At university level FERPA rights belong to the student (an "eligible student", § 99.5), not to
parents. SentinelLMS has **no parent, guest or alumni role at all** (proposal Section 2.3), so no
one outside the university can reach a student's records through the system.

## Requirement-by-requirement mapping

| # | FERPA requirement | How SentinelLMS meets it | Evidence | Status |
|---|---|---|---|---|
| 1 | **Consent before disclosure** (§ 99.30): no disclosure of personally identifiable information from education records without the student's written consent, unless an exception applies | Records are only ever shown to the student themself and to university officials whose role and scope give them a need (row 2). There is no export, API or sharing feature that discloses records outside the university. | `rbac/access.py` default deny; `test_student_sees_enrolled_offerings_and_only_their_own_records` | Built (Phase 3) |
| 2 | **School-official exception with "reasonable methods"** (§ 99.31(a)(1)(ii)): officials may access records only where they have a *legitimate educational interest*, and the institution must use reasonable methods (physical, technological or administrative) to ensure they access only those records | **Scoped RBAC.** Every permission is checked on the server against a grant whose scope must cover the record: a Lecturer reaches only their own offering, a Head of Department only their department, a Dean only their faculty, an Advisor only their advisees. Roles that have no educational interest (System Administrator, Helpdesk, Security Officer, Executive, QA) cannot read grades or submissions at all. | `rbac/catalogue.py`; `test_lecturer_is_limited_to_their_own_offering`, `test_head_of_department_has_nothing_outside_their_department`, `test_advisor_sees_only_their_advisees`, `test_system_administrator_cannot_see_academic_records_or_logs` | Built (Phase 3) |
| 3 | **Record of requests and disclosures** (§ 99.32): keep a record of each request for access to, and each disclosure of, a student's records | Hash-chained, append-only `audit_log` records who did what, to which object, from which IP, and whether it was allowed or denied; refused accesses are also `security_events`. Viewing and exporting records will be logged as they are built. | `audit/migrations/0002`, `audit/tests/test_audit_chain.py`; `test_a_student_is_refused_and_the_refusal_is_logged` | Built (Phases 1–3, 9: `record.view` entries for gradebook, advisee, transcript and anonymised-results views) |
| 4 | **Right to inspect and review** (§ 99.10): within 45 days of a request | Students see their own released grades, submissions and attendance directly; a full copy (ZIP: all records plus submitted files) comes through an *access* request, due in **30 days** (stricter than FERPA's 45), downloadable only by the student with a fresh authenticator code. | `privacy/services.py` `collect`, `write_export`; `test_access_request_export_needs_a_fresh_code_and_only_the_owner_gets_it`, `test_requests_are_due_in_30_days_and_staff_can_make_them_too` | Built (Phase 8) |
| 5 | **Right to seek amendment** (§ 99.20) and a hearing if refused (§ 99.21) | *Rectify* data-subject requests for personal data; for marks, the grade-change workflow (Lecturer requests → Head of Department endorses → Registrar approves), every step recorded in insert-only `grade_changes`. | `data_subject_requests` type `rectify` (DPO must record the outcome; a refusal needs a reason, which is the basis for the hearing); `test_only_the_dpo_handles_requests_and_never_their_own`; Phase 6 grade-change tests | Built (Phases 6 and 8) |
| 6 | **Annual notification of rights** (§ 99.7) | Versioned privacy notice that every user must accept at first sign-in, re-shown when the version changes; acceptance stored in `consents` with the version. The notice will include the FERPA rights summary. | `accounts/privacy_consent.html`, `test_first_login_requires_mfa_enrolment_then_privacy_consent` | Built (Phases 2 and 8: notice v2026-12 has the FERPA section; `test_notice_has_ferpa_rights_and_optional_consent_can_be_withdrawn`) |
| 7 | **Directory information** (§ 99.37): may be disclosed without consent only after public notice and a chance to opt out | SentinelLMS designates **no** directory information: there is no public directory and no profile visible outside a student's own courses. This is stricter than FERPA requires, so no opt-out mechanism is needed. | Design decision (proposal Section 2.3) | Built (by design) |
| 8 | **Limits on redisclosure** (§ 99.33) | Officials cannot export or bulk-download records except through audited report features limited by scope; the security-awareness page that staff must acknowledge forbids forwarding records to personal accounts. | `rbac/awareness.html`; `test_staff_roles_stay_inactive_until_the_awareness_page_is_acknowledged` | Built (Phase 3); exports Phase 9 |
| 9 | **Rights belong to the eligible student** (§ 99.5) | No parent, guest or alumni access exists, so parents can only see records the student chooses to share outside the system. | Proposal Section 2.3; role catalogue has no parent role | Built (by design) |
| 10 | **Safeguarding records** (expected by "reasonable methods"; US Department of Education guidance) | MFA for every account, Argon2id passwords, lockout, encryption of national IDs and MFA secrets, least-privilege database roles, TLS, WAF, audit chain. | Phase 0–2 evidence files | Built (Phases 0–2) |

## Remaining gaps and how they will be closed

| Gap | Treatment | Phase |
|---|---|---|
| Record-level view logging for grades and submissions | Done: `record.view` audit entries (gradebook, advisee, transcript, anonymised results) | 9 (done) |
| 45-day deadline for access requests | Done: `due_at` = 30 days, overdue requests flagged in the DPO queue | 8 (done) |
| FERPA rights text in the privacy notice | Done: "Your rights over your education records" section in v2026-12 | 8 (done) |

## Added in Phases 7 and 8

| FERPA concern | How SentinelLMS meets it | Evidence |
|---|---|---|
| Advising notes and attendance are education records | Only the student's assigned advisor (one grant per advisee) and the course staff see them; advising notes are encrypted at rest; advisors see released grades only | `test_advisor_sees_only_advisees_released_grades_and_notes_are_encrypted` |
| Private communication about a student | Messages are visible only to sender and recipient (404 for anyone else, the System Administrator included); the audit log records who and when, never the content | `test_messages_only_to_contacts_and_private_to_both_parties` |
| Erasure must not destroy records the institution must keep | Erasure anonymises the person but keeps grades, grade changes and attendance | `test_erasure_anonymises_but_keeps_grades` |
| Unauthorised disclosure (breach) | Breach register with the 72-hour notification clock, alerts to the DPO and Security Officer | `test_breach_register_72_hour_clock_and_alerts` |
