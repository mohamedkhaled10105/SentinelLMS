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
