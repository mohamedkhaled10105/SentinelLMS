"""Tiny test-data builders (no extra dependency)."""

from __future__ import annotations

import itertools
from datetime import date, timedelta
from decimal import Decimal

from django.utils import timezone

from accounts.models import User
from assessments.models import Assignment, Grade
from courses.models import Course, CourseOffering, Enrolment
from organisation.models import AcademicTerm, Department, Faculty

_seq = itertools.count(1)


def n() -> int:
    return next(_seq)


def user(**kw) -> User:
    i = n()
    kw.setdefault("name", f"Test User {i}")
    return User.objects.create_user(f"U{i:06d}", f"user{i}@example.edu", "a-long-test-password", **kw)


def department() -> Department:
    i = n()
    faculty = Faculty.objects.create(code=f"F{i}", name=f"Faculty {i}")
    return Department.objects.create(faculty=faculty, code=f"D{i}", name=f"Department {i}")


def term() -> AcademicTerm:
    i = n()
    start = date(2026, 9, 1) + timedelta(days=i)
    return AcademicTerm.objects.create(
        code=f"T{i}", name=f"Term {i}", start_date=start, end_date=start + timedelta(days=100)
    )


def offering() -> CourseOffering:
    i = n()
    course = Course.objects.create(department=department(), code=f"C{i}", title=f"Course {i}", credits=15)
    return CourseOffering.objects.create(course=course, term=term(), section="A")


def enrolment(**kw) -> Enrolment:
    return Enrolment.objects.create(
        offering=kw.pop("offering", None) or offering(), student=kw.pop("student", None) or user(), **kw
    )


def assignment(off: CourseOffering | None = None) -> Assignment:
    return Assignment.objects.create(
        offering=off or offering(),
        title="Coursework 1",
        max_score=Decimal("100"),
        weight=Decimal("50"),
        due_at=timezone.now() + timedelta(days=7),
    )


def grade(**kw) -> Grade:
    kw.setdefault("student", user())
    kw.setdefault("graded_by", user())
    kw.setdefault("assignment", assignment())
    kw.setdefault("score", Decimal("70"))
    return Grade.objects.create(**kw)
