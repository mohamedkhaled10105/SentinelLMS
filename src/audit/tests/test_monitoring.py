"""Phase 11: security events and audit actions reach the log stream (for Loki alerts), without
secrets, and the nightly export writes a chained, hashed, append-only record."""

import gzip
import hashlib
import io
import json
import logging
from datetime import UTC, datetime

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from accounts.services import security_event
from audit import services as audit
from audit.models import SecurityEvent
from rbac.tests.helpers import person

pytestmark = pytest.mark.django_db


@pytest.fixture
def security_log(caplog):
    for name in ("sentinel.security", "sentinel.audit"):
        logging.getLogger(name).addHandler(caplog.handler)
    caplog.set_level(logging.INFO)
    yield caplog
    for name in ("sentinel.security", "sentinel.audit"):
        logging.getLogger(name).removeHandler(caplog.handler)


def test_security_events_are_logged_without_the_attempted_username(security_log):
    user = person("student")
    security_event(
        SecurityEvent.Type.LOGIN_FAILED, user=user, username="hunter2-typed-as-username", reason="bad"
    )
    rec = next(r for r in security_log.records if r.getMessage() == "security_event")
    assert rec.event_type == "login_failed" and rec.user_id == str(user.pk) and rec.d_reason == "bad"
    assert "hunter2" not in json.dumps(vars(rec), default=str)
    assert rec.privileged is False


def test_new_device_of_a_privileged_account_is_flagged(security_log):
    admin, student = person("sysadmin"), person("student")
    security_event(SecurityEvent.Type.NEW_DEVICE, user=admin, severity="info")
    security_event(SecurityEvent.Type.NEW_DEVICE, user=student, severity="info")
    flags = {
        r.user_id: r.privileged for r in security_log.records if getattr(r, "event_type", "") == "new_device"
    }
    assert flags == {str(admin.pk): True, str(student.pk): False}


def test_audit_actions_are_mirrored_without_details(security_log):
    actor = person("registrar")
    audit.record(
        "transcript.issue", actor=actor, details={"student": "S123", "national_id": "29901011234567"}
    )
    rec = next(r for r in security_log.records if r.getMessage() == "audit")
    assert rec.action == "transcript.issue" and rec.actor_id == str(actor.pk)
    assert "29901011234567" not in json.dumps(vars(rec), default=str) and not hasattr(rec, "details")


class _FakeLoki:
    def __init__(self, lines):
        self.lines = lines

    def __call__(self, url, timeout=30):
        assert url.startswith("http://loki:3100/loki/api/v1/query_range?")
        body = {"data": {"result": [{"stream": {"service": "web"}, "values": self.lines}]}}
        self.lines = []  # second page empty
        return io.BytesIO(json.dumps(body).encode())


def test_export_is_hashed_chained_and_append_only(tmp_path, monkeypatch, settings):
    settings.LOKI_URL = "http://loki:3100"
    today = datetime.now(UTC).date()
    audit.record("demo.action", details={"n": 1})
    ns = str(int(datetime.now(UTC).timestamp() * 1e9))
    monkeypatch.setattr("urllib.request.urlopen", _FakeLoki([[ns, '{"message": "hello"}']]))
    call_command("export_logs", "--date", today.isoformat(), "--out", str(tmp_path))
    folder = tmp_path / today.isoformat()
    manifest = json.loads((folder / "manifest.json").read_text())
    for name, digest in manifest["files"].items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest
    assert manifest["line_counts"]["logs.ndjson.gz"] == 1 and manifest["line_counts"]["audit.ndjson.gz"] >= 1
    rows = [json.loads(x) for x in gzip.open(folder / "audit.ndjson.gz", "rt")]
    assert (
        rows[-1]["row_hash"] == manifest["audit_last_row_hash"]
        and manifest["previous_manifest_sha256"] is None
    )
    # never overwritten
    with pytest.raises(CommandError):
        call_command("export_logs", "--date", today.isoformat(), "--out", str(tmp_path))
    # the next day links to this day's manifest
    monkeypatch.setattr("urllib.request.urlopen", _FakeLoki([]))
    nxt = today.fromordinal(today.toordinal() + 1)
    call_command("export_logs", "--date", nxt.isoformat(), "--out", str(tmp_path))
    linked = json.loads((tmp_path / nxt.isoformat() / "manifest.json").read_text())[
        "previous_manifest_sha256"
    ]
    assert linked == (folder / "manifest.sha256").read_text().split()[0]
