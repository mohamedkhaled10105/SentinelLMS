"""Phase 9: dashboards, faculty reports, QA anonymised results, transcripts, exam timetable."""

from datetime import timedelta

import pytest
from django.db import DatabaseError, transaction
from django.test import Client
from django.utils import timezone

from accounts.tests.helpers import get, login, post
from assessments.models import Assignment, ExamSession, Grade
from attendance.models import AttendanceRecord
from audit.models import AuditLog
from core.tests.dbroles import db_role
from organisation.models import Faculty
from rbac import catalogue
from rbac.tests.helpers import enrol, person, world
from reports import services

pytestmark = pytest.mark.django_db
_sessions: dict = {}


@pytest.fixture(autouse=True)
def _reset():
    _sessions.clear()


def signed_in(user):
    if user.pk not in _sessions:
        c = Client()
        login(c, user)
        _sessions[user.pk] = c
    return _sessions[user.pk]


def grade(item, student, score, by, status="locked"):
    now = timezone.now()
    return Grade.objects.create(
        assignment=item,
        student=student,
        score=score,
        status=status,
        graded_by=by,
        released_by=by,
        released_at=now,
        locked_at=now if status == "locked" else None,
    )


@pytest.fixture
def uni():
    w = world()
    off = w.cs_offering
    p = {
        "exec": person("executive"),
        "dean": person("dean", catalogue.FACULTY, w.eng.pk),
        "other_dean": person("dean", catalogue.FACULTY, w.bus.pk),
        "qa": person("qa_officer"),
        "registrar": person("registrar"),
        "exams": person("exams_officer"),
        "lecturer": person("lecturer", catalogue.OFFERING, off.pk),
    }
    students = [person("student", name=f"Student {i}") for i in range(6)]
    for s in students:
        enrol(s, off)
    now = timezone.now()
    a = Assignment.objects.create(
        offering=off,
        title="CW1",
        max_score=100,
        weight=100,
        due_at=now,
        sheet_locked_at=now,
        sheet_locked_by=p["exams"],
        sheet_approved_at=now,
        sheet_approved_by=p["lecturer"],
    )
    for s, score in zip(students, [35, 45, 55, 65, 75, 38], strict=True):
        grade(a, s, score, p["lecturer"])
    for s in students:
        AttendanceRecord.objects.create(
            offering=off,
            student=s,
            session_date=timezone.localdate(),
            status="present",
            recorded_by=p["lecturer"],
        )
    return w, p, students, a


# --------------------------------------------------------------------------- dashboards
def test_dashboard_only_for_the_executive_and_suppresses_small_groups(uni):
    w, p, students, _ = uni
    assert get(signed_in(p["exec"]), "/reports/institution/").status_code == 200
    for who in ("dean", "qa", "registrar", "lecturer"):
        assert get(signed_in(p[who]), "/reports/institution/").status_code == 403, who
    # A deleted (soft-deleted) assessment with grades must not count or break the report.
    gone = Assignment.objects.create(
        offering=w.cs_offering, title="Withdrawn CW", max_score=10, weight=10, due_at=timezone.now()
    )
    grade(gone, students[0], 1, p["lecturer"], status="released")
    Assignment.objects.filter(pk=gone.pk).delete()
    rows = {r["label"]: r for r in services.institution_dashboard()}
    eng = rows["Engineering"]
    assert eng["students"] == 6 and eng["pass_rate"] == 67 and eng["attendance"] == 100
    assert eng["bands"]["0-39"] == "<5"  # two people: shown as <5
    # A faculty with three students: counts suppressed, percentages hidden.
    for s in students[:3]:
        enrol(s, w.acc_offering)
    bus = {r["label"]: r for r in services.institution_dashboard()}["Business"]
    assert bus["students"] == "<5" and bus["pass_rate"] is None and bus["attendance"] is None


def test_reports_run_as_lms_readonly_which_cannot_read_credentials(uni):
    w, *_ = uni
    with db_role("lms_readonly"):
        services.institution_dashboard()
        services.faculty_report(w.eng)
        services.anonymised_results(w.cs_offering)
        services.transcript(uni[2][0].pk)
    with db_role("lms_readonly") as c:
        with pytest.raises(DatabaseError), transaction.atomic():
            c.execute("SELECT password_hash FROM users")


def test_csv_export_is_audited_and_neutralises_formulas(uni):
    w, p, *_ = uni
    Faculty.objects.filter(pk=w.eng.pk).update(name='=HYPERLINK("http://evil","x")')
    r = get(signed_in(p["exec"]), "/reports/institution/?format=csv")
    body = r.content.decode()
    assert r["Content-Type"].startswith("text/csv") and "'=HYPERLINK" in body
    assert "\n=HYPERLINK" not in body and AuditLog.objects.filter(action="report.export").exists()
    assert (
        services.csv_safe("+1") == "'+1"
        and services.csv_safe("@x") == "'@x"
        and services.csv_safe("ok") == "ok"
    )


def test_dean_sees_only_own_faculty(uni):
    w, p, *_ = uni
    assert get(signed_in(p["dean"]), f"/reports/faculty/{w.eng.pk}/").status_code == 200
    assert get(signed_in(p["dean"]), f"/reports/faculty/{w.bus.pk}/").status_code == 403
    assert get(signed_in(p["other_dean"]), f"/reports/faculty/{w.eng.pk}/").status_code == 403


# --------------------------------------------------------------------------- QA
def test_qa_sees_pseudonyms_never_names_and_small_cohorts_are_refused(uni):
    w, p, students, _ = uni
    page = get(signed_in(p["qa"]), f"/reports/qa/{w.cs_offering.pk}/results/").content.decode()
    assert "P-" in page and "Student 1" not in page and students[0].university_id not in page
    assert services.pseudonym(w.cs_offering.pk, students[0].pk) != services.pseudonym(
        w.acc_offering.pk, students[0].pk
    )
    small = services.anonymised_results(w.acc_offering)
    assert small["suppressed"]
    assert get(signed_in(p["lecturer"]), f"/reports/qa/{w.cs_offering.pk}/results/").status_code == 403
    assert AuditLog.objects.filter(action="record.view", details__record="anonymised_results").exists()


# --------------------------------------------------------------------------- transcripts
def test_registrar_issues_a_signed_transcript_that_anyone_can_verify(uni):
    w, p, students, _ = uni
    s = students[2]
    r = post(signed_in(p["registrar"]), f"/reports/transcripts/{s.pk}/")
    token = r.context["token"]
    assert token and AuditLog.objects.filter(action="transcript.issue").exists()
    data = services.verify_transcript(token)
    assert data["u"] == s.university_id and data["c"][0][3] == "55.0" and data["c"][0][4] == "Pass"
    public = Client()  # no account needed
    ok = post(public, "/reports/transcripts/verify/", {"token": token})
    assert b"Genuine transcript" in ok.content
    bad = post(public, "/reports/transcripts/verify/", {"token": token[:-4] + "AAAA"})
    assert b"Genuine transcript" not in bad.content and b"not valid" in bad.content


def test_transcript_shows_locked_marks_only_and_students_see_only_their_own(uni):
    w, p, students, a = uni
    Grade.objects.filter(assignment=a, student=students[1]).update(status="released", locked_at=None)
    t = services.transcript(students[1].pk)
    assert t["courses"][0]["result"] == "In progress" and t["courses"][0]["mark"] is None
    assert get(signed_in(students[0]), f"/reports/transcripts/{students[0].pk}/").status_code == 200
    assert (
        post(signed_in(students[0]), f"/reports/transcripts/{students[0].pk}/").status_code == 403
    )  # no self-issue
    assert get(signed_in(students[0]), f"/reports/transcripts/{students[1].pk}/").status_code == 403
    assert get(signed_in(p["lecturer"]), f"/reports/transcripts/{students[1].pk}/").status_code == 403


def test_transcript_verification_is_rate_limited(uni, monkeypatch):
    from reports import views

    monkeypatch.setattr(views, "TRANSCRIPT_CHECKS_PER_HOUR", 2)
    c = Client()
    for _ in range(3):
        r = post(c, "/reports/transcripts/verify/", {"token": "x"})
    assert b"Too many checks" in r.content


# --------------------------------------------------------------------------- exams
def _slot(hours=48, length=2):
    start = timezone.now() + timedelta(hours=hours)
    return start, start + timedelta(hours=length)


def test_exam_timetable_refuses_room_and_student_clashes(uni):
    w, p, students, _ = uni
    c = signed_in(p["exams"])
    start, end = _slot()
    data = {
        "offering": w.cs_offering.pk,
        "kind": "exam",
        "starts_at": start.strftime("%Y-%m-%dT%H:%M"),
        "ends_at": end.strftime("%Y-%m-%dT%H:%M"),
        "room": "Hall A",
    }
    assert post(c, "/reports/exams/", data).status_code == 302
    enrol(students[0], w.acc_offering)
    post(c, "/reports/exams/", {**data, "offering": w.acc_offering.pk})  # same room
    post(c, "/reports/exams/", {**data, "offering": w.acc_offering.pk, "room": "Hall B"})  # student clash
    assert ExamSession.objects.count() == 1
    for who in ("registrar", "lecturer"):
        assert post(signed_in(p[who]), "/reports/exams/", {**data, "room": "Hall C"}).status_code == 403
    page = get(signed_in(students[0]), "/reports/exams/mine/").content
    assert b"Hall A" in page


def test_resits_only_for_failed_students_after_results_are_final(uni):
    w, p, students, a = uni
    from assessments import exams

    start, end = _slot(hours=24 * 30)
    session = exams.schedule(
        actor=p["exams"],
        offering=w.cs_offering,
        kind="resit",
        starts_at=start,
        ends_at=end,
        room="Resit room",
    )
    assert exams.participants(session) == {students[0].pk, students[5].pk}  # 35 and 38
    assert b"Resit room" in get(signed_in(students[0]), "/reports/exams/mine/").content
    assert b"Resit room" not in get(signed_in(students[2]), "/reports/exams/mine/").content
    # Before the sheet is locked nobody is eligible.
    Assignment.objects.filter(pk=a.pk).update(sheet_locked_at=None)
    from django.core.exceptions import ValidationError

    with pytest.raises(ValidationError):
        exams.schedule(
            actor=p["exams"],
            offering=w.cs_offering,
            kind="resit",
            starts_at=start + timedelta(days=1),
            ends_at=end + timedelta(days=1),
            room="R2",
        )


# --------------------------------------------------------------------------- FERPA record-view logging
def test_viewing_other_peoples_records_is_logged(uni):
    w, p, students, a = uni
    get(signed_in(p["lecturer"]), f"/assess/assignment/{a.pk}/grades/")
    get(signed_in(p["registrar"]), f"/reports/transcripts/{students[3].pk}/")
    views = AuditLog.objects.filter(action="record.view")
    assert views.filter(details__record="gradebook").exists()
    assert views.filter(details__record="transcript", details__student=students[3].university_id).exists()
