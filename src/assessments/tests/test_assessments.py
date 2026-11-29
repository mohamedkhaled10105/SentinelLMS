"""Phase 6: assignments, submissions, quizzes and the grade workflow (proposal 2.4, 5.2)."""

from datetime import timedelta
from decimal import Decimal

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError, transaction
from django.test import Client
from django.utils import timezone

from accounts.tests.helpers import get, login, post
from assessments import services
from assessments.models import Assignment, Grade, GradeChange, Quiz, QuizAttempt, QuizQuestion, Submission
from audit.models import AuditLog
from content import clamd
from rbac import catalogue
from rbac.tests.helpers import enrol, person, world

pytestmark = pytest.mark.django_db
PDF = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"

_sessions: dict = {}


@pytest.fixture(autouse=True)
def _setup(settings, tmp_path, monkeypatch):
    _sessions.clear()
    settings.SENTINEL_FILESTORE = str(tmp_path)
    monkeypatch.setattr(clamd, "scan_file", lambda path: clamd.ScanResult(False))


def signed_in(user):
    if user.pk not in _sessions:
        c = Client()
        login(c, user)
        _sessions[user.pk] = c
    return _sessions[user.pk]


@pytest.fixture
def uni():
    w = world()
    off = w.cs_offering
    people = {
        "lecturer": person("lecturer", catalogue.OFFERING, off.pk),
        "ta": person("ta", catalogue.OFFERING, off.pk),
        "hod": person("head_of_department", catalogue.DEPARTMENT, w.cs.pk),
        "registrar": person("registrar"),
        "exams": person("exams_officer"),
        "student": person("student"),
        "other": person("student"),
    }
    enrol(people["student"], off)
    enrol(people["other"], off)
    now = timezone.now()
    assignment = Assignment.objects.create(
        offering=off,
        title="Threat model report",
        max_score=100,
        weight=40,
        due_at=now + timedelta(days=3),
        late_until=now + timedelta(days=4),
    )
    return w, people, assignment


def submit_pdf(client, assignment, name="report.pdf"):
    return post(client, f"/assess/assignments/{assignment.pk}/", {"upload": SimpleUploadedFile(name, PDF)})


# --------------------------------------------------------------------------- assignments
def test_only_the_lecturer_creates_assignments(uni):
    w, p, _ = uni
    data = {
        "title": "Lab 1",
        "description": "",
        "max_score": 20,
        "weight": 10,
        "due_at": (timezone.now() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"),
        "late_until": "",
    }
    assert (
        post(signed_in(p["lecturer"]), f"/assess/{w.cs_offering.pk}/assignments/add/", data).status_code
        == 302
    )
    assert Assignment.objects.filter(title="Lab 1").exists()
    for who in ("ta", "student", "hod"):
        r = post(signed_in(p[who]), f"/assess/{w.cs_offering.pk}/assignments/add/", {**data, "title": who})
        assert r.status_code == 403, who
    assert AuditLog.objects.filter(action="assessment.create").exists()


# --------------------------------------------------------------------------- submissions and receipts
def test_student_submits_and_gets_a_signed_receipt(uni, django_capture_on_commit_callbacks):
    _, p, a = uni
    with django_capture_on_commit_callbacks(execute=True):
        assert submit_pdf(signed_in(p["student"]), a).status_code == 302
    sub = Submission.objects.get(student=p["student"])
    assert not sub.is_late and sub.sha256 == sub.file.sha256 and sub.file.scan_status == "clean"
    token = services.receipt_for(sub)
    assert services.verify_receipt(token)["h"] == sub.sha256
    tampered = token[:-3] + ("AAA" if token[-3:] != "AAA" else "BBB")
    assert services.verify_receipt(tampered) is None
    page = post(signed_in(p["student"]), "/assess/receipts/verify/", {"token": token}).content
    assert b"Valid receipt" in page
    # another student cannot use the page to learn about someone else's submission
    page = post(signed_in(p["other"]), "/assess/receipts/verify/", {"token": token}).content
    assert b"Valid receipt" not in page and b"not valid" in page


def test_late_then_closed_and_resubmission_keeps_history(uni):
    _, p, a = uni
    c = signed_in(p["student"])
    submit_pdf(c, a, "v1.pdf")
    Assignment.objects.filter(pk=a.pk).update(due_at=timezone.now() - timedelta(hours=1))
    submit_pdf(c, a, "v2.pdf")
    current = Submission.objects.get(student=p["student"])
    assert current.is_late and current.file.original_name == "v2.pdf"
    assert Submission.all_objects.filter(student=p["student"]).count() == 2  # the first one is kept
    Assignment.objects.filter(pk=a.pk).update(late_until=timezone.now() - timedelta(minutes=1))
    r = submit_pdf(c, a, "v3.pdf")
    assert r.status_code == 200 and b"Submissions are closed" in r.content
    assert Submission.objects.get(student=p["student"]).file.original_name == "v2.pdf"


def test_submission_rate_limit(uni, monkeypatch):
    _, p, a = uni
    monkeypatch.setattr(services, "SUBMISSIONS_PER_HOUR", 1)
    c = signed_in(p["student"])
    submit_pdf(c, a)
    r = submit_pdf(c, a)
    assert b"Too many submissions" in r.content


def test_who_can_download_a_submission(uni, django_capture_on_commit_callbacks):
    w, p, a = uni
    with django_capture_on_commit_callbacks(execute=True):
        submit_pdf(signed_in(p["student"]), a)
    sub = Submission.objects.get()
    url = f"/assess/submissions/{sub.pk}/download/"
    for who in ("student", "ta", "lecturer", "hod"):
        r = get(signed_in(p[who]), url)
        assert r.status_code == 200 and r["Content-Disposition"].startswith("attachment"), who
    for who in ("other", "registrar", "exams"):
        assert get(signed_in(p[who]), url).status_code == 403, who
    outsider = person("lecturer", catalogue.OFFERING, w.cs_offering_2.pk)
    assert get(signed_in(outsider), url).status_code == 403
    assert AuditLog.objects.filter(action="submission.download").count() == 4


# --------------------------------------------------------------------------- grade workflow
def gb(a):
    return f"/assess/assignment/{a.pk}/grades/"


def test_full_grade_workflow_with_separation_of_duties(uni):
    _, p, a = uni
    student = p["student"]
    st, ta, lect = signed_in(student), signed_in(p["ta"]), signed_in(p["lecturer"])
    hod, reg, exams = signed_in(p["hod"]), signed_in(p["registrar"]), signed_in(p["exams"])

    # 1. TA drafts; the student sees nothing
    post(ta, gb(a), {"action": "save", "student": student.pk, "score": "62", "feedback": "Good start"})
    grade = Grade.objects.get(student=student)
    assert grade.status == "draft"
    assert b"62" not in get(st, "/assess/my-grades/").content
    assert b"62.00" not in get(st, f"/assess/assignments/{a.pk}/").content

    # 2. the TA cannot release; the Lecturer can
    assert post(ta, gb(a), {"action": "release"}).status_code == 403
    post(lect, gb(a), {"action": "release"})
    grade.refresh_from_db()
    assert grade.status == "released" and grade.released_by == p["lecturer"]
    assert b"62.00" in get(st, "/assess/my-grades/").content

    # 3. changing a released grade needs a reason and is kept in the history
    post(lect, gb(a), {"action": "save", "student": student.pk, "score": "65", "feedback": "", "reason": ""})
    grade.refresh_from_db()
    assert grade.score == 62
    post(
        lect,
        gb(a),
        {
            "action": "save",
            "student": student.pk,
            "score": "65",
            "feedback": "",
            "reason": "Marking error in Q2",
        },
    )
    grade.refresh_from_db()
    assert grade.score == 65 and GradeChange.objects.filter(grade=grade, approved_by=None).count() == 1

    # 4. the HoD approves the sheet, the Examinations Officer locks it (not the Lecturer)
    assert post(lect, gb(a), {"action": "approve"}).status_code == 403
    post(hod, gb(a), {"action": "approve"})
    assert post(lect, "/assess/grade-sheets/", {"kind": "assignment", "pk": a.pk}).status_code == 403
    post(exams, "/assess/grade-sheets/", {"kind": "assignment", "pk": a.pk})
    grade.refresh_from_db()
    a.refresh_from_db()
    assert grade.status == "locked" and a.is_locked

    # 5. after lock nobody edits directly
    post(lect, gb(a), {"action": "save", "student": student.pk, "score": "99", "feedback": "", "reason": "x"})
    grade.refresh_from_db()
    assert grade.score == 65

    # 6. request (Lecturer) -> endorse (HoD) -> approve (Registrar)
    url = f"/assess/grades/{grade.pk}/change/"
    post(lect, url + "request/", {"new_score": "70", "reason": "Re-mark after appeal"})
    assert post(lect, url + "endorse/").status_code == 403  # lecturers cannot endorse
    assert post(hod, url + "approve/").status_code == 403  # the HoD cannot approve
    post(reg, url + "approve/")  # not endorsed yet: refused by the workflow
    grade.refresh_from_db()
    assert grade.score == 65
    post(hod, url + "endorse/")
    post(reg, url + "approve/")
    grade.refresh_from_db()
    assert grade.score == 70 and grade.change_requested_by is None
    change = GradeChange.objects.get(grade=grade, approved_by=p["registrar"])
    assert (change.old_score, change.new_score, change.requested_by) == (
        Decimal(65),
        Decimal(70),
        p["lecturer"],
    )

    actions = set(AuditLog.objects.values_list("action", flat=True))
    assert {
        "grade.draft",
        "grade.release",
        "grade.update",
        "grade_sheet.approve",
        "grade_sheet.lock",
        "grade_change.request",
        "grade_change.endorse",
        "grade_change.approve",
    } <= actions


def test_grade_history_cannot_be_rewritten(uni):
    _, p, a = uni
    g = services.save_grade(actor=p["lecturer"], item=a, student=p["student"], score=Decimal(50), feedback="")
    services.release(actor=p["lecturer"], item=a)
    services.save_grade(
        actor=p["lecturer"], item=a, student=p["student"], score=Decimal(55), feedback="", reason="r"
    )
    with pytest.raises(DatabaseError), transaction.atomic():
        GradeChange.objects.filter(grade=g).update(new_score=99)


def test_nobody_endorses_or_approves_their_own_change(uni):
    _, p, a = uni
    g = services.save_grade(actor=p["lecturer"], item=a, student=p["student"], score=Decimal(50), feedback="")
    services.release(actor=p["lecturer"], item=a)
    services.approve_sheet(actor=p["hod"], item=a)
    services.lock_sheet(actor=p["exams"], item=a)
    g.refresh_from_db()
    services.request_change(actor=p["hod"], grade=g, new_score=Decimal(60), reason="r")
    with pytest.raises(Exception, match="your own"):
        services.endorse_change(actor=p["hod"], grade=g)
    services.endorse_change(actor=p["lecturer"], grade=g)
    with pytest.raises(Exception, match="requested or endorsed"):
        services.approve_change(actor=p["lecturer"], grade=g)


def test_scores_above_the_maximum_are_refused(uni):
    _, p, a = uni
    post(
        signed_in(p["ta"]),
        gb(a),
        {"action": "save", "student": p["student"].pk, "score": "101", "feedback": ""},
    )
    assert not Grade.objects.exists()


def test_students_and_other_lecturers_cannot_open_the_gradebook(uni):
    w, p, a = uni
    assert get(signed_in(p["student"]), gb(a)).status_code == 403
    outsider = person("lecturer", catalogue.OFFERING, w.cs_offering_2.pk)
    assert get(signed_in(outsider), gb(a)).status_code == 403


def test_examinations_officer_does_not_see_marks(uni):
    _, p, a = uni
    services.save_grade(actor=p["lecturer"], item=a, student=p["student"], score=Decimal("87.5"), feedback="")
    services.release(actor=p["lecturer"], item=a)
    services.approve_sheet(actor=p["hod"], item=a)
    page = get(signed_in(p["exams"]), "/assess/grade-sheets/").content
    assert b"Threat model report" in page and b"87.5" not in page
    assert get(signed_in(p["exams"]), gb(a)).status_code == 403


def test_a_sheet_cannot_be_locked_before_approval(uni):
    _, p, a = uni
    services.save_grade(actor=p["lecturer"], item=a, student=p["student"], score=Decimal(50), feedback="")
    services.release(actor=p["lecturer"], item=a)
    with pytest.raises(Exception, match="approve"):
        services.lock_sheet(actor=p["exams"], item=a)


# --------------------------------------------------------------------------- quizzes
@pytest.fixture
def quiz(uni):
    w, p, _ = uni
    now = timezone.now()
    q = Quiz.objects.create(
        offering=w.cs_offering,
        title="STRIDE quiz",
        opens_at=now - timedelta(hours=1),
        closes_at=now + timedelta(hours=1),
        time_limit_minutes=10,
        max_attempts=1,
        max_score=10,
        weight=10,
    )
    q1 = QuizQuestion.objects.create(
        quiz=q,
        position=0,
        type="single",
        text="T in STRIDE?",
        options=["Theft", "Tampering"],
        correct_answer="2",
        points=1,
    )
    q2 = QuizQuestion.objects.create(
        quiz=q,
        position=1,
        type="multiple",
        text="Confidentiality threats?",
        options=["Information disclosure", "Denial of service", "Spoofing"],
        correct_answer=["1"],
        points=1,
    )
    q3 = QuizQuestion.objects.create(
        quiz=q,
        position=2,
        type="short",
        text="Name the injection in <script>",
        options=[],
        correct_answer=["XSS", "cross-site scripting"],
        points=2,
    )
    return q, (q1, q2, q3)


def test_correct_answers_never_reach_the_student(uni, quiz):
    _, p, _ = uni
    q, _ = quiz
    c = signed_in(p["student"])
    r = post(c, f"/assess/quizzes/{q.pk}/start/")
    attempt_page = get(c, r["Location"]).content.decode()
    assert "T in STRIDE?" in attempt_page
    assert "cross-site scripting" not in attempt_page and "Correct" not in attempt_page
    assert "Correct" not in get(c, f"/assess/quizzes/{q.pk}/").content.decode()


def test_quiz_is_marked_on_the_server(uni, quiz):
    _, p, _ = uni
    q, (q1, q2, q3) = quiz
    c = signed_in(p["student"])
    loc = post(c, f"/assess/quizzes/{q.pk}/start/")["Location"]
    post(c, loc, {f"q_{q1.pk}": "2", f"q_{q2.pk}": ["1", "3"], f"q_{q3.pk}": " xss "})
    att = QuizAttempt.objects.get()
    assert att.submitted_at is not None and att.score == Decimal("7.50")  # 3 of 4 points -> 7.5 / 10
    # one attempt only
    r = post(c, f"/assess/quizzes/{q.pk}/start/")
    assert QuizAttempt.objects.count() == 1 and r["Location"].endswith(f"/assess/quizzes/{q.pk}/")


def test_answers_after_the_server_deadline_are_rejected(uni, quiz):
    _, p, _ = uni
    q, (q1, *_) = quiz
    c = signed_in(p["student"])
    loc = post(c, f"/assess/quizzes/{q.pk}/start/")["Location"]
    att = QuizAttempt.objects.get()
    QuizAttempt.objects.filter(pk=att.pk).update(
        started_at=timezone.now() - timedelta(minutes=20), deadline_at=timezone.now() - timedelta(minutes=5)
    )
    post(c, loc, {f"q_{q1.pk}": "2"})
    att.refresh_from_db()
    assert att.score == 0 and att.answers == {}


def test_closed_quiz_and_other_students_attempts(uni, quiz):
    _, p, _ = uni
    q, _ = quiz
    loc = post(signed_in(p["student"]), f"/assess/quizzes/{q.pk}/start/")["Location"]
    assert get(signed_in(p["other"]), loc).status_code == 403  # someone else's attempt
    Quiz.objects.filter(pk=q.pk).update(
        closes_at=timezone.now() - timedelta(minutes=1), opens_at=timezone.now() - timedelta(hours=2)
    )
    post(signed_in(p["other"]), f"/assess/quizzes/{q.pk}/start/")
    assert not QuizAttempt.objects.filter(student=p["other"]).exists()


def test_quiz_scores_become_draft_grades(uni, quiz):
    _, p, _ = uni
    q, (q1, *_) = quiz
    c = signed_in(p["student"])
    loc = post(c, f"/assess/quizzes/{q.pk}/start/")["Location"]
    post(c, loc, {f"q_{q1.pk}": "2"})
    post(signed_in(p["lecturer"]), f"/assess/quiz/{q.pk}/grades/", {"action": "import_quiz"})
    g = Grade.objects.get(quiz=q, student=p["student"])
    assert g.status == "draft" and g.score == Decimal("2.50")
