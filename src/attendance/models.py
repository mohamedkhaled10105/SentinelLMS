"""Attendance and advising (proposal Section 3, Communication group): attendance_records,
advising_links."""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.fields import EncryptedTextField
from core.models import BaseModel, SoftDeleteModel


class AttendanceRecordStatus(models.TextChoices):
    PRESENT = "present", "Present"
    ABSENT = "absent", "Absent"
    LATE = "late", "Late"
    EXCUSED = "excused", "Excused"


class AttendanceRecord(SoftDeleteModel):
    Status = AttendanceRecordStatus

    offering = models.ForeignKey(
        "courses.CourseOffering", on_delete=models.PROTECT, related_name="attendance"
    )
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="attendance")
    session_date = models.DateField()
    status = models.CharField(max_length=10, choices=Status.choices)
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")

    class Meta:
        db_table = "attendance_records"
        constraints = [
            models.UniqueConstraint(
                fields=["offering", "student", "session_date"],
                condition=models.Q(deleted_at__isnull=True),
                name="attendance_one_per_session",
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=AttendanceRecordStatus.values), name="attendance_status_valid"
            ),
        ]


class AdvisingLink(BaseModel):
    """Which academic advisor looks after which student (scope for the Advisor role)."""

    advisor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="advisees")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="advisors")
    notes = EncryptedTextField(blank=True, default="")  # (enc) advising notes are sensitive records
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = "advising_links"
        constraints = [
            models.UniqueConstraint(
                fields=["advisor", "student"],
                condition=models.Q(is_active=True),
                name="advising_unique_active",
            ),
            models.CheckConstraint(
                condition=~models.Q(advisor=models.F("student")), name="advising_not_self"
            ),
        ]
