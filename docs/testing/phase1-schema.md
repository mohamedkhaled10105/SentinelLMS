# Phase 1 verification evidence (18 November 2026)

Scope: the 36-table schema (proposal Section 3), field-level encryption, least-privilege database
roles and the append-only, hash-chained audit log.

## Automated tests (PostgreSQL 16, `docker compose ... --profile test run --rm test`)

111 passed (24 from Phase 0, 87 new).

| Area | Tests | What they prove |
|---|---|---|
| Schema | `core/tests/test_schema.py` | Exactly the 36 proposal tables exist; UUID primary key and `created_at`/`updated_at` on all 35 non-audit tables; `audit_log` types match the proposal DDL (`bigint`, `timestamptz`, `inet`, `jsonb`); soft delete on the 7 academic-record tables; `users` columns follow Section 3 (`password_hash`, `last_login_at`, ...) |
| Encryption | `core/tests/test_encryption.py` | The database holds Fernet ciphertext, Python sees plaintext; the same value encrypts differently each time; tampered ciphertext is rejected; the MFA secret is encrypted; filtering on an encrypted column raises instead of silently matching; the blind index enforces a unique national ID (also across different formatting) and is keyed and domain-separated; **key rotation** re-encrypts under the new key and old data stays readable |
| Integrity | `core/tests/test_integrity.py` | Soft delete (single and bulk) keeps the record; restore and hard delete; one enrolment per student per offering; no negative scores; a grade is for exactly one item; release and lock are recorded; no self-approved grade change; a grade change needs a reason; term dates and a single current term; scoped role grants need a scope and are unique while active; a privileged role must require MFA; upload size, hash format and safe storage names; case-insensitive unique e-mail |
| Audit chain | `audit/tests/test_audit_chain.py` | Rows link from the genesis hash; `row_hash = SHA-256(prev_hash ‖ payload)`; the application cannot forge ids, times or hashes; sensitive details are redacted; ORM update/delete refused; UPDATE/DELETE/TRUNCATE refused by trigger **even for the superuser**; refused for `lms_app` by privileges; `lms_app` can still append; `grade_changes` is append-only too; the verifier detects an edited row, an edited row whose hash was recomputed, and a deleted row; a broken chain creates a critical security event and the command exits non-zero |
| Privileges | `core/tests/test_db_privileges.py` | `lms_app` has no DDL and cannot touch `django_migrations`; normal DML works; `lms_readonly` sees non-sensitive user columns only, no credential tables, and cannot write |

## Live checks on the dev stack (real logins, no superuser)

| Check | Result |
|---|---|
| Fresh database migrated as `lms_migrate` | all migrations applied; grants re-applied by the post-migrate hook |
| `makemigrations --check` | No changes detected |
| `check --deploy --fail-level WARNING` (prod settings) | No issues |
| Web app connects as | `lms_app` (not a superuser) |
| 3 audit entries written as `lms_app`, then `verify_audit_chain` | `Audit chain OK: 3 rows, head #3 3eddc029…` |
| As `lms_app`: `UPDATE` / `DELETE` / `TRUNCATE audit_log` | `permission denied for table audit_log` (all three) |
| As `lms_app`: `CREATE TABLE` | `permission denied for schema public` |
| Daily task through Celery (`audit.tasks.verify_audit_chain`) | succeeded: `{'ok': True, 'rows': 3, 'head_id': 3, 'problems': 0}` |
| `beat` scheduler | running (`beat: Starting...`, schedule in code) |
| Site through Nginx after the change | `/` 200, `/healthz` 404, `?q=<script>` 403 |

## Static analysis

| Check | Result |
|---|---|
| Ruff (incl. flake8-bandit) | All checks passed. Justified suppressions: `DJ001` on `national_id_hash` (NULL needed for the partial unique index), `S105` on two settings that hold secret *file names*, `S608` on GRANT/REVOKE built from module constants (identifiers cannot be bound as parameters) |
| Bandit `-ll` | No issues (one `nosec B608`, same justification) |

## Design notes for the report

- **Why the trigger assigns the id.** The id is drawn from the audit sequence *after* taking a
  transaction-level advisory lock, so id order is exactly chain order even with concurrent
  requests, and there are no gaps from an identity default.
- **Canonical payload.** Each row is serialised as a PostgreSQL `jsonb` array, so field
  boundaries are unambiguous (no `a|b` collisions) and JSON details serialise deterministically.
- **What the chain cannot prove on its own.** Deleting the newest rows leaves a valid shorter
  chain. The daily job logs the head id and hash to stdout, which Loki keeps off-box (Phase 11),
  so a truncated tail shows up as a head that went backwards (risk R23).
- **Blind index.** Encrypted values are randomised and cannot be searched, so national-ID
  uniqueness uses an HMAC-SHA256 of the normalised value under a separate key (risk R27).
- **MFA table.** Built on django-otp's abstract `Device`, `ThrottlingMixin` and `TimestampMixin`,
  but with the TOTP secret encrypted (stock django-otp stores it in plaintext). Verification
  logic arrives in Phase 2 without a schema change.
