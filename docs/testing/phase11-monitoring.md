# Phase 11 verification evidence: central logging, alerts and the incident runbook (30 November 2026)

Proposal references:

- **Section 5.7:** sources, collection, alerts, retention, incident response.
- **Section 4:** "Grafana Alloy ships all logs to Grafana Loki and Grafana, reachable only through an SSH
  tunnel".
- **Section 8:** "Grafana alerts firing" as evidence.

The MITRE ATT&CK mapping comes from the materials review (Lab 2 SOC / detection-engineering exercise,
Lab 4 "compound events from logs").

## Design summary

- **Collection.**
  - Grafana Alloy reads every SentinelLMS container's Docker log file, read-only. The container name
    comes from the logging driver's `tag`, so **the Docker socket is never mounted** (proposal 5.4).
  - Other projects on the same Docker host are dropped at the collector.
  - Labels: `service`, `stream`, `level` and `logger` for Django/Celery, and `kind=access|modsec` for
    Nginx.
- **What the application now logs.**
  - Every security event: failed login, lockout, MFA failure, new device (flagged `privileged`), role
    grant, permission denial, malware, audit-chain break.
  - Every audit action, as one JSON line each.
  - Users appear as their random UUID. The attempted username is never logged (people type passwords
    into that box), and audit details (which can hold personal data) stay in the database only.
- **Storage.** Loki on the internal `mon` network, TSDB schema v13, **180-day retention** (Egypt Law
  175/2018) enforced by the compactor.
- **Grafana.**
  - Loopback only (`127.0.0.1:3000`), opened through the SSH tunnel.
  - Admin password from a Docker secret; sign-up and anonymous access off; no plugins; telemetry off.
  - Joins the `app` network only to send alert e-mail.
  - Dashboards and alert rules are provisioned from files and cannot be edited in the UI.
- **Alerts as code.** `scripts/gen_grafana.py` defines the ten rules from proposal 5.7 in one table. Each
  carries its ATT&CK technique and a link to its runbook playbook:

| Alert | Query (LogQL, simplified) | Threshold | ATT&CK |
|---|---|---|---|
| Brute force | failed logins by IP, 5 min | > 10 | T1110 |
| Privileged new device | `new_device` with `privileged=true` | > 0 | T1078 |
| Denial burst | permission denials by account, 5 min | > 20 | T1083 |
| WAF block | ModSecurity records with rule 949110 | > 0 | T1190 |
| Privileged role granted | `privileged_role_granted` | > 0 | T1098 |
| Audit chain broken | `audit_chain_broken`, 15 min | > 0 | T1565 / T1070 |
| Malware blocked | `malware_detected`, 15 min | > 0 | T1105 |
| Log gap: Nginx, application | `absent_over_time(...[10m])` | fires when absent | T1562 |
| AIDE changes | AIDE log stream (added in Phase 12) | > 0 | T1565 |

- **Nightly hashed export.** `manage.py export_logs`, run by the `logexport` job, writes one folder per
  UTC day:
  - every log line from Loki and the day's audit rows (with their hash chain), as gzipped NDJSON;
  - a manifest with each file's SHA-256 and the SHA-256 of the **previous day's manifest**, so exported
    days form a chain.
  - A day is never overwritten. Phase 12 copies the folders to the external drive.
- **Incident-response runbook.** `docs/report/incident-response.md` follows NIST SP 800-61: roles, the
  six lifecycle steps, and one playbook per alert (anchors match the alert links).

## Automated tests: 4 new, 295 in total, all passing

| Test | What it proves |
|---|---|
| `test_security_events_are_logged_without_the_attempted_username` | Event type, user UUID and details are logged; the typed "username" is not |
| `test_new_device_of_a_privileged_account_is_flagged` | `privileged=true` for a System Administrator, false for a student |
| `test_audit_actions_are_mirrored_without_details` | Action and actor are logged; details (e.g. a national ID) are not |
| `test_export_is_hashed_chained_and_append_only` | File hashes match the manifest; audit rows keep their chain; a second export of the same day is refused; the next day links to this day's manifest |

## Live drill (dev stack, real attack-like traffic)

| Step | What happened | Alert |
|---|---|---|
| 13 failed logins from one IP, one every 12.5 s | All reached Django: Nginx allows 10 login requests per minute, and the first, faster run was partly refused with 429 | **Brute force fired** (T1110), e-mailed, then resolved |
| Faster run (12 more) | The **per-IP throttle locked the address** after 20 failures in 15 minutes; the drill's own student sign-in from that IP was then refused | (defence layer, no alert needed) |
| SQL injection and XSS probes | Blocked by ModSecurity (rule 949110) | **WAF block fired** (T1190) |
| A student requests 22 forbidden pages | All refused (403) and logged | **Denial burst fired** (T1083) |
| Security Officer signs in from a fresh browser | User got a "new sign-in" e-mail; event flagged `privileged=true` | **Privileged new device fired** (T1078) |
| Privileged role granted (drill) | `privileged_role_granted` event | **New privileged role fired** (T1098) |
| Audit row 258 changed as database superuser (triggers disabled), daily check run by the Celery worker | `row 258: row_hash does not match the row's contents`, critical event; row restored and the chain verified again | **Audit chain broken fired** (T1565/T1070) |
| Nginx stopped at 08:30:08 UTC | No Nginx log lines | **Log gap fired at 08:40:20** (T1562), e-mail `[FIRING:1] No logs from Nginx for 10 minutes`; Nginx restarted at 08:40:51 |

During the drill, Redis also refused `FLUSHDB` from the application user (`NoPermissionError`): the ACL removes dangerous commands (Phase 0), so even the app cannot wipe Redis.

**Nightly export, live:** `export_logs --date 2026-11-30` wrote 3,580 log lines and 72 audit rows. Files are mode 0600, owned by the app user, and `sha256sum manifest.json` equals `manifest.sha256`.

Alert e-mails reached the Security Officer's inbox (Mailpit) as `[FIRING:1] … (T1110 …)` and `[RESOLVED] …`: evidence in `docs/evidence/phase11/`.

**Result: 7 of the 10 alerts fired live and were e-mailed** (brute force, privileged new device, denial burst, WAF block, privileged role, audit chain, log gap). Not fired live: malware (its event type was tested end to end with EICAR in Phase 5), the application log gap (same rule type as the Nginx one, shown above), and AIDE (source added in Phase 12).
