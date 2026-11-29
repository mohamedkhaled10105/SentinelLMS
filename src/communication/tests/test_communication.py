"""Phase 7: announcements, forums, private messages, attendance and advising (proposal 2.2, 2.4, 5.2)."""

from datetime import timedelta

import pytest
from django.db import connection
from django.test import Client
from django.utils import timezone

from accounts.tests.helpers import get, login, post
from assessments.models import Assignment, Grade
from attendance import services as attendance
from attendance.models import AdvisingLink, AttendanceRecord
from audit.models import AuditLog
from communication import services
from communication.models import Announcement, ForumPost, ForumThread, Message
from courses.services import sync_course_staff
from privacy.models import Consent
from rbac import catalogue
from rbac.tests.helpers import enrol, person, world

pytestmark = pytest.mark.django_db
_sessions: dict = {}


@pytest.fixture(autouse=True)
def _reset():
    _sessions.clear()
    from django.core.cache import cache

    cache.clear()  # rate-limit counters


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
    p = {
        "lecturer": person("lecturer", catalogue.OFFERING, off.pk),
        "ta": person("ta", catalogue.OFFERING, off.pk),
        "student": person("student"),
        "classmate": person("student"),
        "outsider": person("student"),  # enrolled in another course only
        "other_lecturer": person("lecturer", catalogue.OFFERING, w.acc_offering.pk),
        "sysadmin": person("sysadmin"),
    }
    enrol(p["student"], off)
    enrol(p["classmate"], off)
    enrol(p["outsider"], w.acc_offering)
    for who in ("lecturer", "ta", "other_lecturer"):
        sync_course_staff(p[who])
    return w, p


# --------------------------------------------------------------------------- announcements
def test_lecturer_announces_students_in_scope_read_and_script_is_removed(uni):
    w, p = uni
    url = f"/talk/{w.cs_offering.pk}/announcements/"
    body = "<p>Lab moved to <b>room 4</b></p><script>alert(1)</script>"
    assert post(signed_in(p["lecturer"]), url, {"title": "Room change", "body": body}).status_code == 302
    item = Announcement.objects.get()
    assert "<script" not in item.body and "<b>room 4</b>" in item.body
    page = get(signed_in(p["student"]), url)
    assert page.status_code == 200 and b"Room change" in page.content
    for who in ("student", "ta"):  # neither may post
        assert post(signed_in(p[who]), url, {"title": "x", "body": "x"}).status_code == 403
    for who in ("outsider", "other_lecturer", "sysadmin"):  # nobody outside the course reads it
        assert get(signed_in(p[who]), url).status_code == 403, who
    assert AuditLog.objects.filter(action="announcement.create").exists()


def test_announcement_email_only_for_students_who_consented(
    uni, mailoutbox, django_capture_on_commit_callbacks
):
    w, p = uni
    Consent.objects.create(
        user=p["classmate"], policy_version="2026-12", purpose=services.EMAIL_PURPOSE, given_at=timezone.now()
    )
    with django_capture_on_commit_callbacks(execute=True):
        services.post_announcement(actor=p["lecturer"], offering=w.cs_offering, title="Exam", body="Room 4")
    assert [m.to for m in mailoutbox] == [[p["classmate"].email]]
    assert "Room 4" not in mailoutbox[0].body  # the text itself is not e-mailed


# --------------------------------------------------------------------------- forums
def test_forum_scope_and_moderation_hides_but_keeps_the_post(uni):
    w, p = uni
    forum = f"/talk/{w.cs_offering.pk}/forum/"
    r = post(signed_in(p["student"]), forum, {"title": "Question on STRIDE", "body": "What is S?"})
    thread = ForumThread.objects.get()
    assert r.status_code == 302
    post(
        signed_in(p["classmate"]),
        f"/talk/threads/{thread.pk}/",
        {"body": "Spoofing <img src=x onerror=alert(1)>"},
    )
    reply = ForumPost.objects.get()
    assert "onerror" not in reply.body
    assert get(signed_in(p["outsider"]), forum).status_code == 403
    assert get(signed_in(p["outsider"]), f"/talk/threads/{thread.pk}/").status_code == 403
    # Only the Lecturer moderates; the TA answers but cannot hide posts.
    assert post(signed_in(p["ta"]), f"/talk/posts/{reply.pk}/hide/", {"reason": "x"}).status_code == 403
    assert (
        post(signed_in(p["lecturer"]), f"/talk/posts/{reply.pk}/hide/", {"reason": "off topic"}).status_code
        == 302
    )
    reply.refresh_from_db()
    assert reply.is_hidden and reply.hidden_by == p["lecturer"] and ForumPost.objects.count() == 1
    page = get(signed_in(p["student"]), f"/talk/threads/{thread.pk}/").content
    assert b"hidden by a moderator" in page and b"Spoofing" not in page
    assert AuditLog.objects.filter(action="forum.post_hide", details__reason="off topic").exists()
    # A locked thread takes no replies.
    post(signed_in(p["lecturer"]), f"/talk/threads/{thread.pk}/lock/")
    post(signed_in(p["student"]), f"/talk/threads/{thread.pk}/", {"body": "late reply"})
    assert ForumPost.objects.count() == 1


def test_forum_posts_are_rate_limited(uni, monkeypatch):
    w, p = uni
    monkeypatch.setattr(services, "POSTS_PER_HOUR", 2)
    forum = f"/talk/{w.cs_offering.pk}/forum/"
    for i in range(3):
        post(signed_in(p["student"]), forum, {"title": f"t{i}", "body": "b"})
    assert ForumThread.objects.count() == 2


# --------------------------------------------------------------------------- messages
def test_messages_only_to_contacts_and_private_to_both_parties(uni):
    w, p = uni
    contacts = set(services.contacts(p["student"]))
    assert {p["classmate"], p["lecturer"], p["ta"]} <= contacts
    assert (
        p["outsider"] not in contacts
        and p["other_lecturer"] not in contacts
        and p["sysadmin"] not in contacts
    )
    r = post(
        signed_in(p["student"]),
        "/talk/messages/new/",
        {"recipient": p["lecturer"].pk, "subject": "Extension", "body": "My grandmother is ill"},
    )
    assert r.status_code == 302
    msg = Message.objects.get()
    # Someone outside the course is not even offered as a recipient.
    r = post(
        signed_in(p["student"]),
        "/talk/messages/new/",
        {"recipient": p["outsider"].pk, "subject": "hi", "body": "x"},
    )
    assert r.status_code == 200 and Message.objects.count() == 1
    assert get(signed_in(p["lecturer"]), f"/talk/messages/{msg.pk}/").status_code == 200
    msg.refresh_from_db()
    assert msg.read_at is not None
    for who in ("classmate", "sysadmin"):  # not even the System Administrator
        assert get(signed_in(p[who]), f"/talk/messages/{msg.pk}/").status_code == 404, who
    entry = AuditLog.objects.get(action="message.send")
    assert entry.details == {"to": p["lecturer"].university_id}  # who and when, never the content


def test_messages_are_rate_limited(uni, monkeypatch):
    _, p = uni
    monkeypatch.setattr(services, "MESSAGES_PER_HOUR", 2)
    for i in range(3):
        try:
            services.send_message(sender=p["student"], recipient=p["classmate"], subject=str(i), body="x")
        except Exception as exc:  # noqa: BLE001
            assert "Too many messages" in str(exc)
    assert Message.objects.count() == 2


# --------------------------------------------------------------------------- attendance
def test_attendance_recorded_by_teaching_staff_corrections_keep_history(uni):
    w, p = uni
    url = f"/attendance/{w.cs_offering.pk}/"
    today = timezone.localdate().isoformat()
    data = {
        "session_date": today,
        f"status_{p['student'].pk}": "absent",
        f"status_{p['classmate'].pk}": "present",
    }
    assert post(signed_in(p["ta"]), url, data).status_code == 302
    assert AttendanceRecord.objects.count() == 2
    for who in ("student", "outsider", "other_lecturer"):
        assert post(signed_in(p[who]), url, data).status_code == 403, who
    # Correction: excused instead of absent. The old record is kept (soft-deleted) and audited.
    post(signed_in(p["lecturer"]), url, {**data, f"status_{p['student'].pk}": "excused"})
    rows = AttendanceRecord.all_objects.filter(student=p["student"])
    assert rows.count() == 2 and rows.filter(deleted_at__isnull=True).get().status == "excused"
    assert AuditLog.objects.filter(
        action="attendance.correct", details__to="excused", details__from="absent"
    ).exists()


def test_attendance_refuses_future_dates_and_students_not_enrolled(uni):
    w, p = uni
    url = f"/attendance/{w.cs_offering.pk}/"
    tomorrow = (timezone.localdate() + timedelta(days=1)).isoformat()
    post(signed_in(p["lecturer"]), url, {"session_date": tomorrow, f"status_{p['student'].pk}": "present"})
    today = timezone.localdate().isoformat()
    post(signed_in(p["lecturer"]), url, {"session_date": today, f"status_{p['outsider'].pk}": "present"})
    assert AttendanceRecord.objects.count() == 0


def test_student_sees_own_attendance_and_the_75_percent_flag(uni):
    w, p = uni
    S = AttendanceRecord.Status
    for days, status in enumerate([S.PRESENT, S.ABSENT, S.ABSENT, S.LATE, S.EXCUSED]):
        AttendanceRecord.objects.create(
            offering=w.cs_offering,
            student=p["student"],
            session_date=timezone.localdate() - timedelta(days=days),
            status=status,
            recorded_by=p["lecturer"],
        )
    s = attendance.summary(p["student"], w.cs_offering)
    assert (s.sessions, s.attended, s.excused, s.percent, s.flagged) == (5, 2, 1, 50, True)
    page = get(signed_in(p["student"]), "/attendance/mine/").content
    assert b"50%" in page and b"Below 75%" in page
    # Students cannot open the staff attendance sheet.
    assert get(signed_in(p["student"]), f"/attendance/{w.cs_offering.pk}/").status_code == 403


# --------------------------------------------------------------------------- advising
def test_advisor_sees_only_advisees_released_grades_and_notes_are_encrypted(uni):
    w, p = uni
    advisor = person("advisor", catalogue.STUDENT, p["student"].pk)
    attendance.sync_advising_links(advisor)
    link = AdvisingLink.objects.get(advisor=advisor)
    assert link.student == p["student"] and link.is_active
    a = Assignment.objects.create(
        offering=w.cs_offering, title="CW1", max_score=100, weight=50, due_at=timezone.now()
    )
    a2 = Assignment.objects.create(
        offering=w.cs_offering, title="CW2-draft", max_score=100, weight=50, due_at=timezone.now()
    )
    Grade.objects.create(
        assignment=a,
        student=p["student"],
        score=71,
        status="released",
        graded_by=p["lecturer"],
        released_by=p["lecturer"],
        released_at=timezone.now(),
    )
    Grade.objects.create(assignment=a2, student=p["student"], score=12, status="draft", graded_by=p["ta"])
    page = get(signed_in(advisor), f"/attendance/advising/{p['student'].pk}/").content
    assert b"CW1" in page and b"CW2-draft" not in page  # draft marks never reach the advisor
    assert get(signed_in(advisor), f"/attendance/advising/{p['classmate'].pk}/").status_code == 403
    post(signed_in(advisor), f"/attendance/advising/{p['student'].pk}/", {"notes": "Struggling with crypto"})
    link.refresh_from_db()
    assert link.notes == "Struggling with crypto"
    with connection.cursor() as c:
        c.execute("SELECT notes FROM advising_links WHERE id = %s", [link.pk])
        assert "crypto" not in c.fetchone()[0]  # Fernet ciphertext at rest
    entry = AuditLog.objects.get(action="advising.notes_update")
    assert "crypto" not in str(entry.details)
    # The advisor and advisee can message each other.
    assert advisor in set(services.contacts(p["student"]))
