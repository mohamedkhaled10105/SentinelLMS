# Phase 3 verification evidence (25 November 2026)

Scope: the 15 roles with scoped RBAC (proposal Section 2), separation of duties, audited role
grants, helpdesk and security-officer consoles, the staff security-awareness page and the Django
admin lockdown.

## Design summary

- **Single source of truth:** `src/rbac/catalogue.py` encodes Section 2.2 (role catalogue) and
  2.4 (permission matrix): 15 roles, 62 permissions, 139 role-permission links, copied into the
  database by migration `rbac/0002` and the `sync_rbac` command.
- **Default deny, scoped:** `rbac.access.has_perm(user, perm, obj)` is true only if an *active*
  grant has the permission **and** its scope (institution, faculty, department, programme,
  offering, or a person) covers the object. `offering_filter()` scopes querysets against IDOR.
- **A grant is active only if:** not revoked, not expired, the user has MFA, and (for staff
  roles) the security-awareness page has been acknowledged (proposal Section 7).
- **Who may grant what:** System Administrator assigns staff roles; Dean appoints Heads of
  Department in their faculty; Head of Department assigns Lecturers/TAs in their department;
  Registrar gives the Student role. Nobody can grant or revoke their own roles. Privileged grants
  raise a security event and e-mail the grantee; all grants and revocations are audited.
- **No parent, guest or alumni role** (proposal Section 2.3); see `docs/report/ferpa-mapping.md`.
- **Django admin:** no login form of its own (redirects to the MFA login), System Administrators
  only, only the organisation structure registered (no academic data; built-in Groups removed),
  and 404 on the public Nginx.

## Automated tests

203 passed: 156 from Phases 0–2 and 47 new in `src/rbac/tests/`.

| Area | What the tests prove |
|---|---|
| Catalogue | Exactly the 15 proposal roles exist; database permissions match the catalogue; MFA required for every role; idle timeout 30 min for the 14 staff roles, 60 for Student |
| Permission matrix (2.4) | Lecturer limited to their own offering; TA drafts but cannot release grades or edit assessments; Head of Department has nothing outside their department (the proposal's own CS/Business example); Dean only within their faculty; Registrar approves post-lock changes but cannot edit content or assign staff roles; System Administrator cannot read grades, submissions, materials or the audit log; Security Officer reads logs but cannot assign roles; Helpdesk, DPO, Executive, QA, Examinations Officer and Staff each do their job and cannot read or draft grades; Advisor sees only their advisees; Student sees enrolled offerings and only their own records, never draft grades |
| Scoped queries | `offering_filter` returns only the offerings each role may act on |
| Grant lifecycle | Revoked and expired grants give nothing; staff roles inactive until awareness is acknowledged; no roles without MFA; deactivated users have no permissions |
| Assignment rules | Allowed and refused grants for every grantor role, including out-of-scope attempts; no self-grant; scope must fit the role; privileged grants audited, alerted and raised as security events; revocation takes effect and is audited |
| Pages | Students refused (403) on role, helpdesk and security pages and **the refusal is logged**; anonymous users sent to login; System Administrator refused on the security console; grant and revoke through the page; Head of Department refused outside their department; My roles explains inactive roles; awareness page activates roles |
| Helpdesk | Unlocks without showing academic data; **MFA reset requires a recorded identity check** |
| Security console | Shows events and the audit log; locks an account |
| Admin | No login of its own; System Administrators only; no academic models registered |

## Bugs found by the tests

1. **Refusals were not being recorded.** Every request runs in one transaction
   (`ATOMIC_REQUESTS`). A view that refused access raised `PermissionDenied`, which rolled the
   transaction back, erasing the "permission denied" security event written in it. Fixed with
   `rbac.middleware.DenialLoggingMiddleware`, which records the refusal in `process_exception`,
   after the rollback (risk R38).
2. **Django's built-in Groups model appeared in the admin**, breaking the "organisation only"
   rule. Unregistered.
3. Semgrep flagged a redirect built from `request.path` in the helpdesk view (open-redirect
   pattern). Not exploitable (routing pins the path) but replaced with a fixed URL name.

## Live check (dev stack, through Nginx + ModSecurity, as `lms_app`): 9/9

| Step | Result |
|---|---|
| User without a role gets 403 on the helpdesk console | PASS |
| The refusal is stored as a security event despite the request rollback | PASS |
| ... and in the audit log as a denied action | PASS |
| Helpdesk role inactive before the awareness page | PASS |
| After acknowledging, the helpdesk console opens | PASS |
| Admin URL returns 404 through the public Nginx | PASS |
| Privileged grant raised a security event | PASS |
| Grant recorded in the audit log | PASS |
| Audit chain intact (48 rows) | PASS |

## Static analysis and configuration

| Check | Result |
|---|---|
| Ruff, Bandit `-ll` | Clean |
| Semgrep (p/django, p/python, p/secrets, custom rules) | 0 findings (after the redirect fix) |
| `makemigrations --check` | No changes |
| `check --deploy --fail-level WARNING` | No issues (1 silenced: axes.W006, see Phase 2) |
| Dev database | 15 roles, 139 role-permission links, migrated as `lms_migrate` |
