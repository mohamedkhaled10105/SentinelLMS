# Records of processing activities (UK GDPR Art. 30; Egypt PDPL 151/2020)

Controller: Simpsons University. System: SentinelLMS. Data Protection Officer: the DPO role in
SentinelLMS (proposal Section 2.2). Hosting: university VM in Egypt; Cloudflare carries encrypted traffic
only. Version 1.0, 30 November 2026.

| # | Processing activity | People | Personal data | Purpose | Legal basis | Who receives it (inside the university only) | Retention | Security measures |
|---|---|---|---|---|---|---|---|---|
| 1 | Accounts and sign-in | Students, staff | University ID, name, e-mail, password hash (Argon2id), MFA secret (encrypted), recovery-code hashes | Run accounts; authenticate | Contract | Helpdesk (unlock/reset only), Registrar (student accounts) | While enrolled or employed; anonymised on erasure | MFA for all, lockout, breached-password check, Fernet encryption |
| 2 | Identity data required by regulations | Students, staff | National ID, phone (both encrypted; blind index for lookup) | University regulations | Legal obligation | Registrar | As required by university regulations | Fernet encryption, column-restricted read-only DB role |
| 3 | Teaching and enrolment | Students | Enrolments, course content access | Deliver teaching | Contract | Lecturer/TA of the offering, Head of Department, Registrar | Study + 1 year | Scoped RBAC, audit |
| 4 | Assessment | Students | Submissions (files, SHA-256, time), quiz attempts, grades, grade changes | Assess work, award marks | Contract; legal obligation (academic records) | Lecturer/TA, HoD, Exams Officer (counts only), Registrar | Submissions: study + 1 year (retention job); grades: permanent | Malware scanning, signed receipts, grade workflow with separation of duties, insert-only history |
| 5 | Attendance | Students | Session attendance status | Monitor engagement; attendance rules | Contract | Lecturer/TA, student, assigned advisor | Study + 1 year | Corrections keep history; audit |
| 6 | Academic advising | Students | Advising notes, view of released grades and attendance | Student support | Contract / legitimate interest | The assigned advisor only | Study + 1 year | Notes encrypted at rest; one grant per advisee |
| 7 | Communication | Students, staff | Announcements, forum posts, private messages | Course communication | Contract | Course members; messages only sender and recipient | Messages removed by both parties purged after 30 days | nh3 sanitising, rate limits, moderation without deletion |
| 8 | Optional e-mail alerts | Students | E-mail address, consent record | Notify about new announcements | Consent (withdrawable) | Brevo (processor, Phase 10) for delivery | Until withdrawn | Consent recorded with notice version |
| 9 | Security logging and audit | Everyone | IP address, user agent, actions, refused accesses | Protect accounts and records; investigate incidents | Legitimate interest; Egypt Law 175/2018 | Security Officer; Auditor (read-only) | 180 days online, then 1 year archived | Hash-chained, append-only, separate monitoring network |
| 10 | Data-subject requests | Requesters | Request type, details, outcome, export file | Meet data-protection rights | Legal obligation | DPO | Requests kept as evidence; export files 7 days | Step-up MFA for download, audit |
| 11 | Breach register | People affected (in aggregate) | Description, categories, counts, notifications | Meet breach-notification duties | Legal obligation | DPO, Security Officer | Permanent (accountability) | Restricted to two roles, audit |

No transfers outside Egypt other than encrypted transit through Cloudflare (and, once enabled, e-mail
delivery through Brevo, EU). No automated decision-making. No sale or sharing with third parties. There
is no parent, guest or alumni access (FERPA).
