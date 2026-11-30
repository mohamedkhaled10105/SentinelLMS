# SentinelLMS incident-response runbook

Based on NIST SP 800-61 (Computer Security Incident Handling Guide) and promised in proposal Section
5.7. Version 1.0, 30 November 2026.

- **Owner:** Information Security Officer.
- **Privacy decisions:** Data Protection Officer.
- **Every alert in Grafana links to its playbook below.**

## 1. Roles

| Role | Responsibility in an incident |
|---|---|
| Information Security Officer (IR lead) | Receives Grafana alerts; triages; leads containment; keeps the incident log |
| System Administrator | Containment on the host: pause the VM, block at Cloudflare, restore from backup |
| Data Protection Officer | Decides whether personal data was breached; records it in the breach register; notifies the PDPC (Egypt) or ICO (UK) within 72 hours and the people affected if the risk is high |
| Helpdesk | Unlocks accounts and resets MFA, only after an identity check |
| Senior management | Approves shutdown of the service and external communication |

## 2. The NIST lifecycle in SentinelLMS

1. **Preparation.**
   - Centralised logs: Loki, 180 days.
   - Alerts: Grafana, mapped to MITRE ATT&CK.
   - Hash-chained audit log, nightly hashed export, encrypted backups (restic), this runbook.
   - Accounts ready: Security Officer, DPO, Helpdesk.
2. **Detection and analysis.**
   - An alert e-mail arrives. Open Grafana through the SSH tunnel (`ssh -L 3000:127.0.0.1:3000 …`), then the *SentinelLMS security overview* dashboard.
   - Search Loki for the IP or `user_id`, e.g. `{project="sentinellms"} | json | ip="…"`.
   - Use the security console for audit details.
   - Decide: false positive, event, or incident. Record the time, the evidence and who decided.
3. **Containment.** Use the smallest action that stops the harm:
   - lock the account, or force its logout (security console);
   - block the IP or country at Cloudflare;
   - in the worst case, pause the VM.
4. **Eradication.** Remove the cause: patch, rotate secrets (`scripts/gen_secrets.py --force` plus a redeploy), revoke wrongly granted roles, delete malicious content.
5. **Recovery.**
   - Restore from the last good restic backup if data was changed.
   - Run `manage.py verify_audit_chain`.
   - Watch the dashboards closely for 48 hours.
6. **Post-incident activity.**
   - Lessons learned within a week.
   - Update the risk register: new risk, or new likelihood/impact.
   - Update this runbook.
   - If personal data was involved, the DPO completes the breach register entry (*Privacy → Personal-data breach register*). The 72-hour clock starts at detection.

## 3. Playbooks (one per alert)

<a id="pb-brute-force"></a>
### Brute force: more than 10 failed logins from one IP in 5 minutes (T1110)
- **Already automatic:**
  - django-axes locks an account after 5 failures;
  - the IP is throttled after 20 failures in 15 minutes;
  - Nginx allows 10 login requests per minute;
  - MFA protects every account even if a password is guessed.
- **Check:** is it one account or many (password spraying)? Did any login from that IP **succeed**? Search the IP for `auth.login`.
- **Contain:** block the IP at Cloudflare if it continues. If a login succeeded, lock that account, force its logout, and contact the owner.
- **Escalate** to the DPO if a successful login reached personal data.

<a id="pb-new-device"></a>
### Privileged account signed in from a new device (T1078)
- **Check with the person** through a known channel (phone or in person, not by replying to e-mail): did they sign in?
- **If not:** lock the account, force its logout, and have the Helpdesk reset the password and MFA after an identity check. Then review the audit log for that `user_id` since the sign-in, especially role changes, grade changes and exports.

<a id="pb-denials"></a>
### Burst of permission denials from one account (T1083)
- **Look at which paths** were refused (Loki: `event_type="permission_denied"`, `d_path`). Sequential IDs or guessed URLs suggest IDOR probing.
- **Confirm** no record was actually returned: the denials are proof the scope checks held.
- **Contain:** lock the account if it's deliberate. For a student, follow the university's disciplinary process.

<a id="pb-waf"></a>
### WAF blocked an attack (T1190)
- **Read the ModSecurity record:** `{service="nginx", kind="modsec"}` shows the rule IDs, the matched data and the source IP.
- **One-off scanner noise:** record it and do nothing else.
- **Repeated or targeted attempts:** block the IP at Cloudflare and check that nothing reached the application (no 2xx responses for that IP in the access log).
- **A false positive on legitimate teaching content:** follow the R48 process. Add a narrow exclusion (one argument, one endpoint, one rule tag) and test that real attacks are still blocked.

<a id="pb-role"></a>
### New privileged role granted (T1098)
- **Check** the grant's reason and the person who granted it (audit log `role.grant`) against an approved request.
- **If it's unauthorised:**
  - revoke the role;
  - lock both accounts;
  - review what the role was used for in the meantime.

<a id="pb-audit-chain"></a>
### Audit log hash chain broken (T1565 / T1070): critical
- **Assume** someone with database-superuser access changed history.
- **Preserve evidence:**
  - take the nightly exports from the external drive (their manifests are chained, so the last good day can be proven);
  - snapshot the database;
  - capture the `verify_audit_chain` output, which lists the broken rows.
- **Compare** the broken rows with the exported copies to see what changed.
- **Rotate** the database passwords and review who has superuser access.
- **Tell the DPO** if academic or personal records were altered.

<a id="pb-malware"></a>
### Malware upload blocked (T1105)
- **The file never left quarantine** and was deleted.
- **Tell the uploader** (via their teacher, for a student) that their device is infected. Their account may also be compromised: check recent sign-ins.
- **Several hits from one account:** lock it until cleaned.

<a id="pb-log-gap"></a>
### No logs from a service for 10 minutes (T1562)
- **Check whether the service is down:** `docker compose ps`, then `docker compose logs <service>`.
- **Down:** restart it, and look for the cause (out of memory on the 3 GB VM, a crash).
- **Up but silent:** treat it as possible tampering with logging. Check the Alloy container and the host's Docker log files, and compare with the audit log for the same period.

<a id="pb-aide"></a>
### AIDE reported changed system files (T1565)
- **Compare** the changed files with recent planned changes (updates, deployments).
- **Unexplained changes to binaries, `/etc`, SSH keys or the Docker configuration:**
  - treat the host as compromised;
  - pause the VM and preserve the disk;
  - rebuild from a clean image and restore data from backup;
  - rotate every secret.
