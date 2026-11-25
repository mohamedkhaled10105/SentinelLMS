"""Builders for the access-control tests: a small university with two faculties."""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.utils import timezone

from accounts.tests.helpers import make_user
from courses.models import Course, CourseOffering, Enrolment
from organisation.models import AcademicTerm, Department, Faculty
from privacy.models import Consent
from rbac import catalogue
from rbac.models import Role, UserRole


@dataclass
class World:
    eng: Faculty
    bus: Faculty
    cs: Department
    acc: Department
    cs_offering: CourseOffering
    cs_offering_2: CourseOffering
    acc_offering: CourseOffering


def world() -> World:
    eng = Faculty.objects.create(code="ENG", name="Engineering")
    bus = Faculty.objects.create(code="BUS", name="Business")
    cs = Department.objects.create(faculty=eng, code="CS", name="Computer Science")
    acc = Department.objects.create(faculty=bus, code="ACC", name="Accounting")
    term = AcademicTerm.objects.create(
        code="2026F", name="Fall 2026", start_date="2026-09-01", end_date="2027-01-15"
    )
    sec = Course.objects.create(department=cs, code="KH6000CMD", title="Security", credits=20)
    net = Course.objects.create(department=cs, code="KH5000CMD", title="Networks", credits=20)
    fin = Course.objects.create(department=acc, code="AC1000", title="Finance", credits=20)
    return World(
        eng,
        bus,
        cs,
        acc,
        CourseOffering.objects.create(course=sec, term=term),
        CourseOffering.objects.create(course=net, term=term),
        CourseOffering.objects.create(course=fin, term=term),
    )


def acknowledge_awareness(user) -> None:
    Consent.objects.get_or_create(
        user=user,
        purpose="security_awareness",
        policy_version=settings.SECURITY_AWARENESS_VERSION,
        withdrawn_at=None,
        defaults={"given_at": timezone.now()},
    )


def person(
    role_code: str | None = None, scope_type: str = catalogue.GLOBAL, scope_id=None, *, aware=True, **kw
):
    """A user with MFA, consent, and (optionally) one grant, ready to act."""
    user = make_user(**kw)
    if role_code:
        if role_code in catalogue.SELF_SCOPED:
            scope_type, scope_id = catalogue.STUDENT, user.pk
        UserRole.objects.create(
            user=user,
            role=Role.objects.get(code=role_code),
            scope_type=scope_type,
            scope_id=scope_id,
            reason="test",
        )
        if aware and catalogue.ROLE_BY_CODE[role_code].staff:
            acknowledge_awareness(user)
    return user


def enrol(student, offering) -> Enrolment:
    return Enrolment.objects.create(offering=offering, student=student)
