#!/usr/bin/env python3
"""Generate the Grafana alert rules and the security dashboard from one table (Phase 11).

    python scripts/gen_grafana.py

Every alert from proposal Section 5.7 is defined once below, with its MITRE ATT&CK technique and
the runbook section to follow. Output is JSON (a subset of YAML), so no third-party library is
needed and Grafana reads the files as provisioning YAML. Standard library only.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_RULES = ROOT / "docker/grafana/provisioning/alerting/rules.yaml"
OUT_DASH = ROOT / "docker/grafana/dashboards/security-overview.json"
RUNBOOK = "docs/report/incident-response.md"

APP = '{project="sentinellms", service=~"web|worker", logger="sentinel.security"} | json'

# uid, title, LogQL (instant, returns a number per series), operator, threshold, window (s),
# severity, ATT&CK, runbook anchor, what it means
ALERTS = [
    (
        "brute-force",
        "Brute force: more than 10 failed logins from one IP in 5 minutes",
        f'sum by (ip) (count_over_time({APP} | event_type="login_failed" [5m]))',
        "gt",
        10,
        300,
        "high",
        "T1110 Brute Force",
        "pb-brute-force",
        "Password guessing or credential stuffing from one address. Lockout and the per-IP throttle "
        "already slow it.",
    ),
    (
        "privileged-new-device",
        "Privileged account signed in from a new device",
        f'sum by (user_id) (count_over_time({APP} | event_type="new_device" | privileged="true" [5m]))',
        "gt",
        0,
        300,
        "high",
        "T1078 Valid Accounts",
        "pb-new-device",
        "An administrator-level account (System Administrator, Security Officer, Helpdesk, DPO, Registrar) "
        "signed in from a browser it never used before. Confirm with the person.",
    ),
    (
        "denial-burst",
        "Burst of permission denials from one account",
        f'sum by (user_id) (count_over_time({APP} | event_type="permission_denied" [5m]))',
        "gt",
        20,
        300,
        "medium",
        "T1083 Discovery (access-control probing, IDOR attempts)",
        "pb-denials",
        "One account was refused more than 20 times in 5 minutes: someone may be enumerating IDs or URLs.",
    ),
    (
        "waf-block",
        "WAF blocked an attack (ModSecurity anomaly score exceeded)",
        'sum(count_over_time({project="sentinellms", service="nginx", kind="modsec"} |= "949110" [5m]))',
        "gt",
        0,
        300,
        "medium",
        "T1190 Exploit Public-Facing Application",
        "pb-waf",
        "The OWASP Core Rule Set blocked a request (SQL injection, XSS, traversal...). Check the source IP.",
    ),
    (
        "privileged-role",
        "New privileged role granted",
        f'sum(count_over_time({APP} | event_type="privileged_role_granted" [5m]))',
        "gt",
        0,
        300,
        "high",
        "T1098 Account Manipulation",
        "pb-role",
        "A privileged role was granted. Confirm it was requested and approved.",
    ),
    (
        "audit-chain",
        "Audit log hash chain broken",
        'sum(count_over_time({project="sentinellms", service=~"web|worker",'
        ' logger=~"sentinel.(audit|security)"} |= "audit_chain_broken" [15m]))',
        "gt",
        0,
        900,
        "critical",
        "T1565 Data Manipulation / T1070 Indicator Removal",
        "pb-audit-chain",
        "The daily verification found a broken hash chain: audit history may have been altered.",
    ),
    (
        "malware",
        "Malware upload blocked",
        'sum(count_over_time({project="sentinellms", service="worker", logger="sentinel.security"}'
        ' | json | event_type="malware_detected" [15m]))',
        "gt",
        0,
        900,
        "high",
        "T1105 Ingress Tool Transfer",
        "pb-malware",
        "ClamAV found malware in an upload. The file was deleted from quarantine; "
        "check the uploader's device.",
    ),
    (
        "log-gap-nginx",
        "No logs from Nginx for 10 minutes",
        'absent_over_time({project="sentinellms", service="nginx"}[10m])',
        "gt",
        0,
        600,
        "high",
        "T1562 Impair Defenses",
        "pb-log-gap",
        "The edge stopped logging (it logs a health check every 10 s): it may be down or tampered with.",
    ),
    (
        "log-gap-web",
        "No logs from the application for 10 minutes",
        'absent_over_time({project="sentinellms", service="web"}[10m])',
        "gt",
        0,
        600,
        "high",
        "T1562 Impair Defenses",
        "pb-log-gap",
        "The application stopped logging: it may be down, or logging was disabled.",
    ),
    (
        "aide-change",
        "AIDE reported changed system files",
        'sum(count_over_time({source="aide"} |~ "(?i)(changed|added|removed) entries" [1h]))',
        "gt",
        0,
        3600,
        "high",
        "T1565 Data Manipulation (file integrity)",
        "pb-aide",
        "The daily file-integrity check found changes on the VM (source added in Phase 12).",
    ),
]


def rule(uid, title, expr, op, threshold, window, severity, attack, anchor, meaning) -> dict:
    return {
        "uid": f"sentinel-{uid}",
        "title": title,
        "condition": "C",
        "data": [
            {
                "refId": "A",
                "relativeTimeRange": {"from": window, "to": 0},
                "datasourceUid": "loki",
                "model": {"refId": "A", "expr": expr, "queryType": "instant", "editorMode": "code"},
            },
            {
                "refId": "B",
                "datasourceUid": "__expr__",
                "model": {"refId": "B", "type": "reduce", "expression": "A", "reducer": "last"},
            },
            {
                "refId": "C",
                "datasourceUid": "__expr__",
                "model": {
                    "refId": "C",
                    "type": "threshold",
                    "expression": "B",
                    "conditions": [{"evaluator": {"type": op, "params": [threshold]}}],
                },
            },
        ],
        "noDataState": "OK",
        "execErrState": "Error",
        "for": "0s",
        "annotations": {
            "summary": title,
            "description": meaning,
            "runbook_url": f"{RUNBOOK}#{anchor}",
            "mitre_attack": attack,
        },
        "labels": {"severity": severity, "attack": attack.split()[0]},
    }


def dashboard() -> dict:
    def panel(i, title, expr, kind="timeseries", w=12, legend="{{service}}"):
        return {
            "id": i,
            "type": kind,
            "title": title,
            "datasource": {"type": "loki", "uid": "loki"},
            "gridPos": {"h": 8, "w": w, "x": 0 if i % 2 else 12, "y": (i - 1) // 2 * 8},
            "targets": [{"refId": "A", "expr": expr, "legendFormat": legend, "queryType": "range"}],
        }

    sec = '{project="sentinellms", logger="sentinel.security"} | json'
    panels = [
        panel(
            1,
            "Security events by type (5 min)",
            f"sum by (event_type) (count_over_time({sec} [5m]))",
            legend="{{event_type}}",
        ),
        panel(
            2,
            "Failed logins by IP (5 min)",
            f'sum by (ip) (count_over_time({sec} | event_type="login_failed" [5m]))',
            legend="{{ip}}",
        ),
        panel(
            3,
            "WAF blocks (5 min)",
            'sum(count_over_time({project="sentinellms", service="nginx", kind="modsec"} |= "949110" [5m]))',
            legend="blocked",
        ),
        panel(
            4,
            "HTTP responses by status (5 min)",
            "sum by (status) (count_over_time("
            '{project="sentinellms", service="nginx", kind="access"} | json [5m]))',
            legend="{{status}}",
        ),
        panel(
            5,
            "Audit actions (5 min)",
            'sum by (action) (count_over_time({project="sentinellms", logger="sentinel.audit"} | json [5m]))',
            legend="{{action}}",
        ),
        panel(
            6,
            "Log volume by service (5 min)",
            'sum by (service) (count_over_time({project="sentinellms"} [5m]))',
        ),
        {
            "id": 7,
            "type": "logs",
            "title": "Latest security events",
            "datasource": {"type": "loki", "uid": "loki"},
            "gridPos": {"h": 10, "w": 24, "x": 0, "y": 24},
            "targets": [{"refId": "A", "expr": sec, "queryType": "range"}],
        },
    ]
    return {
        "uid": "sentinel-security",
        "title": "SentinelLMS security overview",
        "tags": ["sentinellms", "security"],
        "timezone": "utc",
        "refresh": "30s",
        "time": {"from": "now-6h", "to": "now"},
        "schemaVersion": 39,
        "panels": panels,
    }


def main() -> None:
    groups = {
        "apiVersion": 1,
        "groups": [
            {
                "orgId": 1,
                "name": "security",
                "folder": "SentinelLMS alerts",
                "interval": "1m",
                "rules": [rule(*a) for a in ALERTS],
            }
        ],
    }
    OUT_RULES.write_text(
        "# Generated by scripts/gen_grafana.py - edit the table there, not this file.\n"
        + json.dumps(groups, indent=2)
        + "\n",
        encoding="utf-8",
    )
    OUT_DASH.write_text(json.dumps(dashboard(), indent=2) + "\n", encoding="utf-8")
    print(f"{len(ALERTS)} alert rules -> {OUT_RULES.relative_to(ROOT)}")
    print(f"dashboard -> {OUT_DASH.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
