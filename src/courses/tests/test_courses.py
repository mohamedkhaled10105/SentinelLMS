"""Phase 4: courses, offerings, approval and enrolments, checked role by role (proposal 2.2/2.4)."""

import pytest
from django.test import Client

from accounts.tests.helpers import get, login, post
from audit.models import AuditLog, SecurityEvent
from courses.models import Course, CourseOffering, CourseStaff, Enrolment
from rbac import catalogue
from rbac.models import UserRole
from rbac.services import ScopeRef, grant_role, revoke_role
from rbac.tests.helpers import enrol, person, world

pytestmark = pytest.mark.django_db


def signed_in(user):
    c = Client()
    login(c, user)
    return c


# --------------------------------------------------------------------------- my courses
def test_my_courses_shows_only_offerings_in_scope():
    w = world()
    student = person("student")
    enrol(student, w.cs_offering)
    lecturer = person("lecturer", catalogue.OFFERING, w.cs_offering_2.pk)
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)

    page = get(signed_in(student), "/courses/").content.decode()
    assert "KH6000CMD" in page and "KH5000CMD" not in page and "AC1000" not in page
    page = get(signed_in(lecturer), "/courses/").content.decode()
    assert "KH5000CMD" in page and "KH6000CMD" not in page
    page = get(signed_in(hod), "/courses/").content.decode()
    assert "KH6000CMD" in page and "KH5000CMD" in page and "AC1000" not in page


def test_a_student_cannot_open_a_course_they_are_not_enrolled_in():
    w = world()
    student = person("student")
    enrol(student, w.cs_offering)
    c = signed_in(student)
    assert get(c, f"/courses/{w.cs_offering.pk}/").status_code == 200
    assert get(c, f"/courses/{w.acc_offering.pk}/").status_code == 403
    assert SecurityEvent.objects.filter(
        event_type="permission_denied", details__permission="offering.read"
    ).exists()


def test_a_withdrawn_student_loses_access():
    w = world()
    student = person("student")
    e = enrol(student, w.cs_offering)
    e.status = Enrolment.Status.WITHDRAWN
    e.save()
    assert get(signed_in(student), f"/courses/{w.cs_offering.pk}/").status_code == 403


# --------------------------------------------------------------------------- staff list follows role grants
def test_course_staff_list_follows_lecturer_and_ta_grants():
    w = world()
    admin = person("sysadmin")
    teacher = person()
    scope = ScopeRef(catalogue.OFFERING, w.cs_offering.pk)
    grant_role(actor=admin, user=teacher, role_code="ta", scope=scope, reason="tutorials")
    assert CourseStaff.objects.get(user=teacher, offering=w.cs_offering).staff_role == "ta"
    grant_role(actor=admin, user=teacher, role_code="lecturer", scope=scope, reason="promoted")
    assert CourseStaff.objects.get(user=teacher, offering=w.cs_offering).staff_role == "lecturer"
    for grant in UserRole.objects.filter(user=teacher, revoked_at__isnull=True):
        revoke_role(actor=admin, grant=grant, reason="left")
    assert not CourseStaff.objects.filter(user=teacher).exists()


# --------------------------------------------------------------------------- propose -> approve -> offering
def test_hod_proposes_dean_approves_hod_creates_offering():
    w = world()
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    dean = person("dean", catalogue.FACULTY, w.eng.pk)
    hod_c, dean_c = signed_in(hod), signed_in(dean)

    proposal = {
        "action": "propose",
        "department": w.cs.pk,
        "code": "kh6100cmd",
        "title": "Secure Coding",
        "credits": 20,
        "description": "",
    }
    assert post(hod_c, "/courses/admin/", proposal).status_code == 302
    course = Course.objects.get(code="KH6100CMD")
    assert course.status == "draft"

    # a draft course cannot run yet (it is not even offered as a choice)
    term = w.cs_offering.term
    r = post(
        hod_c, "/courses/admin/", {"action": "offering", "course": course.pk, "term": term.pk, "section": "B"}
    )
    assert r.status_code == 200 and not CourseOffering.objects.filter(course=course).exists()

    # the HoD cannot approve their own proposal (separation of duties); the Dean can
    assert post(hod_c, f"/courses/admin/{course.pk}/approve/").status_code == 403
    assert post(dean_c, f"/courses/admin/{course.pk}/approve/").status_code == 302
    course.refresh_from_db()
    assert course.status == "active"

    r = post(
        hod_c, "/courses/admin/", {"action": "offering", "course": course.pk, "term": term.pk, "section": "b"}
    )
    assert r.status_code == 302
    assert CourseOffering.objects.filter(course=course, section="B").exists()
    actions = set(AuditLog.objects.values_list("action", flat=True))
    assert {"course.propose", "course.approve", "offering.create"} <= actions


def test_dean_cannot_approve_outside_their_faculty():
    w = world()
    course = Course.objects.create(department=w.acc, code="AC2000", title="Audit", credits=20)
    dean = person("dean", catalogue.FACULTY, w.eng.pk)
    assert post(signed_in(dean), f"/courses/admin/{course.pk}/approve/").status_code == 403
    course.refresh_from_db()
    assert course.status == "draft"


def test_hod_cannot_propose_in_another_department():
    w = world()
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    r = post(
        signed_in(hod),
        "/courses/admin/",
        {
            "action": "propose",
            "department": w.acc.pk,
            "code": "AC3000",
            "title": "x",
            "credits": 20,
            "description": "",
        },
    )
    assert r.status_code == 200  # Accounting is not a valid choice for this HoD
    assert not Course.objects.filter(code="AC3000").exists()


def test_lecturer_and_student_cannot_open_course_administration():
    w = world()
    for user in (person("lecturer", catalogue.OFFERING, w.cs_offering.pk), person("student")):
        assert get(signed_in(user), "/courses/admin/").status_code == 403


# --------------------------------------------------------------------------- enrolments
def test_registrar_enrols_and_withdraws_with_audit():
    w = world()
    student = person("student")
    c = signed_in(person("registrar"))
    assert (
        post(
            c, f"/courses/{w.cs_offering.pk}/enrolments/", {"university_id": student.university_id}
        ).status_code
        == 302
    )
    e = Enrolment.objects.get(student=student, offering=w.cs_offering)
    assert e.status == "enrolled"
    assert (
        post(c, f"/courses/enrolments/{e.pk}/withdraw/", {"reason": "Changed programme"}).status_code == 302
    )
    e.refresh_from_db()
    assert e.status == "withdrawn"
    actions = list(
        AuditLog.objects.filter(action__startswith="enrolment.")
        .order_by("id")
        .values_list("action", flat=True)
    )
    assert actions == ["enrolment.create", "enrolment.withdraw"]
    post(c, f"/courses/{w.cs_offering.pk}/enrolments/", {"university_id": student.university_id})
    e.refresh_from_db()
    assert e.status == "enrolled"  # re-enrolling reuses the row


def test_only_student_accounts_can_be_enrolled():
    w = world()
    lecturer = person("lecturer", catalogue.OFFERING, w.cs_offering.pk)
    r = post(
        signed_in(person("registrar")),
        f"/courses/{w.cs_offering.pk}/enrolments/",
        {"university_id": lecturer.university_id},
    )
    assert r.status_code == 200 and b"Only accounts with the Student role" in r.content


def test_lecturer_reads_but_cannot_change_enrolments():
    w = world()
    student = person("student")
    c = signed_in(person("lecturer", catalogue.OFFERING, w.cs_offering.pk))
    assert get(c, f"/courses/{w.cs_offering.pk}/enrolments/").status_code == 200
    r = post(c, f"/courses/{w.cs_offering.pk}/enrolments/", {"university_id": student.university_id})
    assert r.status_code == 403
    assert not Enrolment.objects.filter(student=student).exists()


def test_student_cannot_see_the_class_list():
    w = world()
    student = person("student")
    enrol(student, w.cs_offering)
    assert get(signed_in(student), f"/courses/{w.cs_offering.pk}/enrolments/").status_code == 403
