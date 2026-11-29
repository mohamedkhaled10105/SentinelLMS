"""Phase 8: consents, data-subject requests, export, erasure, retention, breach register
(proposal Section 7; UK GDPR Arts. 7, 12-21, 33; Egypt PDPL 151/2020; FERPA 34 CFR 99)."""

import io
import json
import zipfile
from datetime import date, timedelta

import pytest
from django.test import Client
from django.utils import timezone

from accounts.models import MFADevice, User
from accounts.tests.helpers import code_for, device_of, get, login, post
from assessments.models import Assignment, Grade, Submission
from audit.models import AuditLog
from communication import services as comms
from communication.models import Message
from content.models import StoredFile
from courses.services import sync_course_staff
from organisation.models import AcademicTerm
from privacy import retention, services, tasks
from privacy.models import Consent, DataSubjectRequest, PersonalDataBreach
from rbac import catalogue
from rbac.tests.helpers import enrol, person, world

pytestmark = pytest.mark.django_db
_sessions: dict = {}


@pytest.fixture(autouse=True)
def _setup(settings, tmp_path):
    _sessions.clear()
    settings.SENTINEL_FILESTORE = str(tmp_path)


def signed_in(user):
    if user.pk not in _sessions:
        c = Client()
        login(c, user)
        _sessions[user.pk] = c
    return _sessions[user.pk]


@pytest.fixture
def uni():
    w = world()
    p = {
        "student": person("student", name="Bart Example"),
        "classmate": person("student"),
        "lecturer": person("lecturer", catalogue.OFFERING, w.cs_offering.pk),
        "dpo": person("dpo"),
        "dpo2": person("dpo"),
        "security": person("security_officer"),
        "registrar": person("registrar"),
    }
    enrol(p["student"], w.cs_offering)
    enrol(p["classmate"], w.cs_offering)
    sync_course_staff(p["lecturer"])
    return w, p


# --------------------------------------------------------------------------- notice and consent
def test_notice_has_ferpa_rights_and_optional_consent_can_be_withdrawn(uni):
    w, p = uni
    c = signed_in(p["student"])
    page = get(c, "/privacy/notice/").content
    assert b"education records" in page and b"FERPA" in page and b"72 hours" in page
    assert post(c, "/privacy/consents/email_alerts/", {"given": "1"}).status_code == 302
    assert p["student"] in comms.email_recipients(w.cs_offering)
    post(c, "/privacy/consents/email_alerts/", {"given": "0"})
    assert p["student"] not in comms.email_recipients(w.cs_offering)
    c_row = Consent.objects.get(user=p["student"], purpose="email_alerts")
    assert c_row.withdrawn_at is not None  # the history is kept
    assert post(c, "/privacy/consents/marketing/", {"given": "1"}).status_code == 404  # unknown purpose
    assert AuditLog.objects.filter(action="privacy.consent_withdrawn").exists()


def test_a_new_notice_version_asks_everyone_again(uni, settings):
    _, p = uni
    settings.PRIVACY_NOTICE_VERSION = "2027-01"
    c = Client()
    login(c, p["classmate"])
    assert get(c, "/courses/")["Location"].startswith("/accounts/privacy")


# --------------------------------------------------------------------------- requests
def test_requests_are_due_in_30_days_and_staff_can_make_them_too(uni):
    _, p = uni
    for who in ("student", "lecturer"):
        assert (
            post(
                signed_in(p[who]), "/privacy/requests/new/", {"type": "rectify", "details": "Name"}
            ).status_code
            == 302
        )
    dsr = DataSubjectRequest.objects.get(user=p["student"])
    assert abs((dsr.due_at - timezone.now()) - timedelta(days=30)) < timedelta(minutes=1)
    post(signed_in(p["student"]), "/privacy/requests/new/", {"type": "rectify"})  # duplicate open request
    assert DataSubjectRequest.objects.filter(user=p["student"]).count() == 1


def test_only_the_dpo_handles_requests_and_never_their_own(uni):
    _, p = uni
    own = services.create_request(user=p["dpo"], type="access", details="")
    other = services.create_request(user=p["student"], type="object", details="analytics")
    for who in ("registrar", "security", "lecturer", "student"):
        assert get(signed_in(p[who]), "/privacy/dpo/requests/").status_code == 403, who
    r = post(
        signed_in(p["dpo"]), f"/privacy/dpo/requests/{own.pk}/", {"action": "complete", "resolution": "done"}
    )
    assert r.status_code == 403
    r = post(
        signed_in(p["dpo"]), f"/privacy/dpo/requests/{other.pk}/", {"action": "reject", "resolution": " "}
    )
    other.refresh_from_db()
    assert other.status == "received"  # a rejection needs a reason
    post(
        signed_in(p["dpo"]),
        f"/privacy/dpo/requests/{other.pk}/",
        {"action": "reject", "resolution": "Needed for the contract"},
    )
    other.refresh_from_db()
    assert other.status == "rejected" and other.handled_by == p["dpo"] and other.resolved_at


def test_access_request_export_needs_a_fresh_code_and_only_the_owner_gets_it(
    uni, django_capture_on_commit_callbacks
):
    w, p = uni
    Message.objects.create(
        sender=p["classmate"], recipient=p["student"], subject="Notes", body="Lecture 7 notes"
    )
    dsr = services.create_request(user=p["student"], type="access", details="")
    with django_capture_on_commit_callbacks(execute=True):
        post(
            signed_in(p["dpo"]),
            f"/privacy/dpo/requests/{dsr.pk}/",
            {"action": "complete", "resolution": "Copy prepared"},
        )
    dsr.refresh_from_db()
    assert dsr.status == "completed" and dsr.export_name  # built by the (eager) Celery task
    url = f"/privacy/requests/{dsr.pk}/export/"
    assert get(signed_in(p["classmate"]), url).status_code == 404
    c = signed_in(p["student"])
    good = post(c, url, {"code": code_for(device_of(p["student"]).secret, 1)})  # next code: no replay
    assert (
        good.status_code == 200
        and "no-store" in good["Cache-Control"]
        and good["Content-Disposition"].startswith("attachment")
    )
    data = json.loads(zipfile.ZipFile(io.BytesIO(b"".join(good.streaming_content))).read("data.json"))
    assert data["profile"]["name"] == "Bart Example"
    assert data["enrolments"][0]["course"] == "KH6000CMD"
    assert data["messages"][0]["body"] == "Lecture 7 notes"
    bad = post(c, url, {"code": "000000"})  # (a wrong code also throttles the device)
    assert bad.status_code == 200 and b"not valid" in bad.content
    assert AuditLog.objects.filter(action="privacy.export_download", outcome="denied").exists()
    assert AuditLog.objects.filter(action="privacy.export_download", outcome="success").exists()


def test_erasure_anonymises_but_keeps_grades(uni):
    w, p = uni
    a = Assignment.objects.create(
        offering=w.cs_offering, title="CW1", max_score=100, weight=50, due_at=timezone.now()
    )
    Grade.objects.create(
        assignment=a,
        student=p["student"],
        score=64,
        status="released",
        graded_by=p["lecturer"],
        released_by=p["lecturer"],
        released_at=timezone.now(),
    )
    Message.objects.create(
        sender=p["student"], recipient=p["classmate"], subject="Hi", body="my phone is 0100"
    )
    dsr = services.create_request(user=p["student"], type="erase", details="Leaving the university")
    services.complete_request(dpo=p["dpo"], dsr=dsr, resolution="Anonymised; grades kept (legal obligation)")
    u = User.objects.get(pk=p["student"].pk)
    assert u.name == services.ERASED_NAME and not u.is_active and not u.has_usable_password()
    assert (
        u.university_id.startswith("ERASED-")
        and u.national_id == ""
        and not MFADevice.objects.filter(user=u).exists()
    )
    assert Grade.objects.filter(student=u, score=64).exists()  # FERPA/legal retention
    assert Message.objects.get(sender=u).body == services.ERASED_MESSAGE
    assert AuditLog.objects.filter(action="privacy.erase").exists()


# --------------------------------------------------------------------------- retention
def test_retention_dry_run_counts_and_real_run_deletes_only_what_is_due(uni):
    w, p = uni
    old_term = AcademicTerm.objects.create(
        code="2024-FALL", name="Fall 2024", start_date=date(2024, 9, 1), end_date=date(2024, 12, 20)
    )
    old_off = type(w.cs_offering).objects.create(course=w.cs_offering.course, term=old_term, section="A")
    old = Assignment.objects.create(
        offering=old_off,
        title="Old CW",
        max_score=100,
        weight=50,
        due_at=timezone.now() - timedelta(days=700),
        sheet_locked_at=timezone.now(),
        sheet_locked_by=p["registrar"],
        sheet_approved_at=timezone.now(),
        sheet_approved_by=p["lecturer"],
    )
    current = Assignment.objects.create(
        offering=w.cs_offering, title="New CW", max_score=100, weight=50, due_at=timezone.now()
    )
    for a in (old, current):
        f = StoredFile.objects.create(
            original_name="cw.pdf",
            mime_type="application/pdf",
            size_bytes=1,
            storage_name=f"t{a.pk.hex}",
            sha256="0" * 64,
            uploaded_by=p["student"],
            scan_status="clean",
        )
        Submission.objects.create(
            assignment=a, student=p["student"], file=f, sha256="0" * 64, submitted_at=timezone.now()
        )
    m = Message.objects.create(
        sender=p["student"],
        recipient=p["classmate"],
        subject="s",
        body="b",
        hidden_by_sender=True,
        hidden_by_recipient=True,
    )
    Message.objects.filter(pk=m.pk).update(updated_at=timezone.now() - timedelta(days=40))
    Message.objects.create(
        sender=p["student"], recipient=p["classmate"], subject="keep", body="b", hidden_by_sender=True
    )

    report = retention.run(dry_run=True)
    assert (report.deleted_submissions, report.deleted_messages) == (1, 1)
    assert Submission.all_objects.count() == 2 and Message.objects.count() == 2
    retention.run(dry_run=False)
    assert list(Submission.all_objects.values_list("assignment__title", flat=True)) == ["New CW"]
    assert list(Message.objects.values_list("subject", flat=True)) == ["keep"]
    assert AuditLog.objects.filter(action="privacy.retention_run").exists()


def test_expired_exports_are_deleted(uni, django_capture_on_commit_callbacks):
    _, p = uni
    dsr = services.create_request(user=p["student"], type="access", details="")
    with django_capture_on_commit_callbacks(execute=True):
        services.complete_request(dpo=p["dpo"], dsr=dsr, resolution="ok")
    dsr.refresh_from_db()
    path = services.export_dir() / dsr.export_name
    assert path.exists()
    DataSubjectRequest.objects.filter(pk=dsr.pk).update(
        export_expires_at=timezone.now() - timedelta(minutes=1)
    )
    retention.run(dry_run=False)
    dsr.refresh_from_db()
    assert not path.exists() and dsr.export_name == ""


# --------------------------------------------------------------------------- breach register
def test_breach_register_72_hour_clock_and_alerts(uni, mailoutbox, django_capture_on_commit_callbacks):
    _, p = uni
    for who in ("registrar", "lecturer", "student"):
        assert get(signed_in(p[who]), "/privacy/breaches/").status_code == 403, who
    detected = timezone.now() - timedelta(hours=50)
    with django_capture_on_commit_callbacks(execute=True):
        r = post(
            signed_in(p["security"]),
            "/privacy/breaches/",
            {
                "title": "Grade export e-mailed to the wrong list",
                "description": "A lecturer sent a spreadsheet to a student mailing list.",
                "data_categories": "names, grades",
                "people_affected": 42,
                "risk": "risk",
                "detected_at": detected.strftime("%Y-%m-%dT%H:%M"),
            },
        )
    assert r.status_code == 302
    b = PersonalDataBreach.objects.get()
    assert b.deadline == b.detected_at + timedelta(hours=72) and not b.overdue
    assert p["dpo"].email in [m.to[0] for m in mailoutbox]  # the DPO is told at once
    mailoutbox.clear()
    with django_capture_on_commit_callbacks(execute=True):
        assert tasks.breach_deadlines() == 1  # 22 h left: under 24 h
    assert {m.to[0] for m in mailoutbox} >= {p["dpo"].email, p["security"].email}
    assert tasks.breach_deadlines() == 0  # warned once
    # Closing needs the DPO's recorded decision.
    url = f"/privacy/breaches/{b.pk}/"
    closed = timezone.now().strftime("%Y-%m-%dT%H:%M")
    post(signed_in(p["dpo"]), url, {"risk": "risk", "closed_at": closed, "decision": ""})
    b.refresh_from_db()
    assert b.closed_at is None
    post(
        signed_in(p["dpo"]),
        url,
        {
            "risk": "risk",
            "authority_notified_at": closed,
            "closed_at": closed,
            "decision": "Reported to the PDPC; 42 students told.",
        },
    )
    b.refresh_from_db()
    assert (
        b.closed_at
        and b.authority_notified_at
        and AuditLog.objects.filter(action="privacy.breach_update").exists()
    )


def test_unlikely_risk_breaches_are_recorded_but_need_no_notification(uni):
    _, p = uni
    b = services.record_breach(
        actor=p["dpo"],
        title="Encrypted laptop lost",
        description="Full-disk encrypted, key not with it",
        data_categories="none readable",
        people_affected=0,
        risk="unlikely",
        detected_at=timezone.now() - timedelta(hours=80),
    )
    assert not b.needs_authority and not b.overdue
