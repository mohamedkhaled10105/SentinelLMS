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
    # Access requests: the prepared copy (a file name in the file store, never a public URL).
    export_name = models.CharField(max_length=100, blank=True, default="")
    export_expires_at = models.DateTimeField(null=True, blank=True)
    export_downloaded_at = models.DateTimeField(null=True, blank=True)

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


class BreachRisk(models.TextChoices):
    UNLIKELY = "unlikely", "Unlikely to result in a risk to people"
    RISK = "risk", "Risk to people (notify the authority)"
    HIGH = "high", "High risk (notify the authority and the people affected)"


class PersonalDataBreach(BaseModel):
    """Breach register (UK GDPR Art. 33(5), Egypt PDPL 151/2020 Art. 7): every personal-data breach
    is recorded, even when it does not need notifying, with the facts, effects and remedial action.
    The authority must be told within 72 hours of detection when there is a risk to people."""

    Risk = BreachRisk

    title = models.CharField(max_length=200)
    description = models.TextField()
    data_categories = models.CharField(max_length=300)  # e.g. "grades, e-mail addresses"
    people_affected = models.PositiveIntegerField(default=0)
    risk = models.CharField(max_length=10, choices=Risk.choices, default=Risk.RISK)
    detected_at = models.DateTimeField()
    reported_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    containment = models.TextField(blank=True)
    contained_at = models.DateTimeField(null=True, blank=True)
    authority_notified_at = models.DateTimeField(null=True, blank=True)  # PDPC (Egypt) / ICO (UK)
    people_notified_at = models.DateTimeField(null=True, blank=True)
    decision = models.TextField(blank=True)  # why notification was or was not needed (DPO)
    closed_at = models.DateTimeField(null=True, blank=True)
    deadline_alert_sent = models.BooleanField(default=False)

    class Meta:
        db_table = "personal_data_breaches"
        ordering = ["-detected_at"]
        constraints = [
            models.CheckConstraint(condition=models.Q(risk__in=BreachRisk.values), name="breach_risk_valid"),
            models.CheckConstraint(
                condition=models.Q(authority_notified_at__isnull=True)
                | models.Q(authority_notified_at__gte=models.F("detected_at")),
                name="breach_notified_after_detection",
            ),
            models.CheckConstraint(
                condition=models.Q(closed_at__isnull=True) | ~models.Q(decision=""),
                name="breach_closed_with_decision",
            ),
        ]

    @property
    def deadline(self):
        from datetime import timedelta

        return self.detected_at + timedelta(hours=72)

    @property
    def needs_authority(self) -> bool:
        return self.risk != BreachRisk.UNLIKELY

    @property
    def overdue(self) -> bool:
        from django.utils import timezone

        return self.needs_authority and self.authority_notified_at is None and timezone.now() > self.deadline
