"""Courses group (proposal Section 3): courses, course_offerings, course_staff, enrolments."""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel, SoftDeleteModel


class CourseStatus(models.TextChoices):
    DRAFT = "draft", "Draft"
    ACTIVE = "active", "Active"
    RETIRED = "retired", "Retired"


class Course(BaseModel):
    Status = CourseStatus

    department = models.ForeignKey(
        "organisation.Department", on_delete=models.PROTECT, related_name="courses"
    )
    code = models.CharField(max_length=20, unique=True)  # e.g. "KH6000CMD"
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    credits = models.PositiveSmallIntegerField()
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.DRAFT)

    class Meta:
        db_table = "courses"
        ordering = ["code"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(credits__gte=1, credits__lte=60), name="courses_credits_range"
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=CourseStatus.values), name="courses_status_valid"
            ),
        ]

    def __str__(self) -> str:
        return self.code


class CourseOffering(BaseModel):
    """One run of a course in one term, e.g. KH6000CMD, Fall 2026, section A."""

    course = models.ForeignKey(Course, on_delete=models.PROTECT, related_name="offerings")
    term = models.ForeignKey("organisation.AcademicTerm", on_delete=models.PROTECT, related_name="offerings")
    section = models.CharField(max_length=10, default="A")

    class Meta:
        db_table = "course_offerings"
        constraints = [
            models.UniqueConstraint(fields=["course", "term", "section"], name="offerings_unique_section"),
        ]

    def __str__(self) -> str:
        return f"{self.course_id}/{self.term_id}/{self.section}"


class CourseStaffStaffRole(models.TextChoices):
    LECTURER = "lecturer", "Lecturer"
    TA = "ta", "Teaching assistant"


class CourseStaff(BaseModel):
    StaffRole = CourseStaffStaffRole

    offering = models.ForeignKey(CourseOffering, on_delete=models.CASCADE, related_name="staff")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="teaching")
    staff_role = models.CharField(max_length=10, choices=StaffRole.choices)

    class Meta:
        db_table = "course_staff"
        constraints = [
            models.UniqueConstraint(fields=["offering", "user"], name="course_staff_unique"),
            models.CheckConstraint(
                condition=models.Q(staff_role__in=CourseStaffStaffRole.values), name="course_staff_role_valid"
            ),
        ]


class EnrolmentStatus(models.TextChoices):
    ENROLLED = "enrolled", "Enrolled"
    WITHDRAWN = "withdrawn", "Withdrawn"
    COMPLETED = "completed", "Completed"


class Enrolment(SoftDeleteModel):
    Status = EnrolmentStatus

    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, related_name="enrolments")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="enrolments")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.ENROLLED)

    class Meta:
        db_table = "enrolments"
        constraints = [
            # Proposal: unique per offering + student.
            models.UniqueConstraint(
                fields=["offering", "student"],
                condition=models.Q(deleted_at__isnull=True),
                name="enrolments_unique_student",
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=EnrolmentStatus.values), name="enrolments_status_valid"
            ),
        ]
