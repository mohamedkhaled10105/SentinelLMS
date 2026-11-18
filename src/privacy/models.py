"""Privacy group (proposal Section 3): consents, data_subject_requests.

Evidence for Egypt PDPL 151/2020 and UK GDPR: which privacy-notice version each person
accepted and for what purpose, and every data-subject request with its deadline and handler.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel


class Consent(BaseModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="consents")
    policy_version = models.CharField(max_length=20)  # e.g. "2026-11"
    purpose = models.CharField(max_length=50)  # e.g. "core_lms", "analytics", "email_alerts"
    given_at = models.DateTimeField()
    withdrawn_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "consents"
        ordering = ["-given_at"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(withdrawn_at__isnull=True)
                | models.Q(withdrawn_at__gte=models.F("given_at")),
                name="consents_withdrawn_after_given",
            ),
            models.UniqueConstraint(
                fields=["user", "policy_version", "purpose"],
                condition=models.Q(withdrawn_at__isnull=True),
                name="consents_one_active",
            ),
        ]


class DataSubjectRequestType(models.TextChoices):
    ACCESS = "access", "Access (copy of my data)"
    RECTIFY = "rectify", "Rectification"
    ERASE = "erase", "Erasure"
    OBJECT = "object", "Objection to processing"


class DataSubjectRequestStatus(models.TextChoices):
    RECEIVED = "received", "Received"
    IN_PROGRESS = "in_progress", "In progress"
    COMPLETED = "completed", "Completed"
    REJECTED = "rejected", "Rejected (with reason)"


class DataSubjectRequest(BaseModel):
    Type = DataSubjectRequestType

    Status = DataSubjectRequestStatus

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="data_requests")
    type = models.CharField(max_length=10, choices=Type.choices)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.RECEIVED)
    details = models.TextField(blank=True)
    due_at = models.DateTimeField()  # statutory deadline (one month under UK GDPR)
    handled_by = models.ForeignKey(  # the DPO
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution = models.TextField(blank=True)

    class Meta:
        db_table = "data_subject_requests"
        ordering = ["due_at"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(type__in=DataSubjectRequestType.values), name="dsr_type_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=DataSubjectRequestStatus.values), name="dsr_status_valid"
            ),
            models.CheckConstraint(
                condition=~models.Q(status__in=["completed", "rejected"])
                | models.Q(resolved_at__isnull=False),
                name="dsr_resolution_recorded",
            ),
        ]
