# Data protection impact assessment (DPIA): SentinelLMS

UK GDPR Art. 35 and the proposal's commitment to "a DPIA" (Section 7). Version 1.0, 30 November 2026.

## 1. Why a DPIA is needed
SentinelLMS processes the education records of every student at scale: grades, submissions, attendance
and advising notes. It also processes national IDs and security logs that track behaviour. Large-scale
processing of records that affect students' futures, plus systematic monitoring, meets the ICO
screening criteria.

## 2. Description of the processing
See `records-of-processing.md` for the eleven activities, their legal bases and retention periods. Data
flows:

- Browser → Cloudflare (TLS) → cloudflared → Nginx with the ModSecurity WAF → Django.
- Django → PostgreSQL (least-privilege roles) and Redis.
- Uploaded files → quarantine → ClamAV → clean store.
- Logs → Loki on the isolated monitoring network.

## 3. Necessity and proportionality
- **Data minimisation.**
  - There is no public directory and no profile outside a student's own courses.
  - The national ID and phone are optional and encrypted.
  - Advisors see released grades only. The Examinations Officer sees counts, not marks.
  - Messages are never copied into logs.
- **Storage limitation.** A nightly retention job removes what is due (submissions after study + 1
  year, expired exports, messages both people removed). The audit log is retained as the law requires.
- **Transparency and rights.** A versioned notice is accepted at first sign-in and again when it
  changes. The privacy page lets people withdraw consent and make requests, which are due in 30 days.
  Access requests are answered with a full export.

## 4. Risks to individuals and measures

| Risk to people | Likelihood × severity before | Measures | Residual |
|---|---|---|---|
| Unauthorised access to grades or submissions (account takeover, IDOR) | Likely × Severe | MFA for every account, scoped RBAC with default-deny tests per role, audit, WAF | Low |
| A staff member browsing records without a need | Possible × Significant | Scope per offering, department or advisee; refusals logged; awareness page before staff roles activate | Low |
| Harassment through messages or forums | Possible × Significant | Contacts-only messaging, rate limits, moderation that keeps evidence, audit of who and when | Low |
| Disclosure of advising notes or identity data in a database leak | Unlikely × Severe | Fernet encryption at the application level, keys outside the DB, read-only role cannot read those columns | Low |
| Export of all a person's data stolen by an account thief | Unlikely × Severe | Step-up MFA at download, owner-only, 7-day expiry, audited | Low |
| Records kept longer than needed | Likely × Minimal | Retention job with dry run and audit | Low |
| Erasure destroying records the student needs later (transcript) | Possible × Significant | Anonymisation keeps grades; the DPO decides and records the outcome | Low |
| Breach not reported in time | Possible × Significant | Breach register with a 72-hour clock and alerts at recording and at 24 h left | Low |

## 5. Outcome
With these measures, the residual risk is low and prior consultation with the authority is not needed.
Review this DPIA when a new purpose, a new processor (e.g. Brevo in Phase 10) or a new data category is
added. Signed off by: the DPO role (for the coursework: the student acting as CISO).
