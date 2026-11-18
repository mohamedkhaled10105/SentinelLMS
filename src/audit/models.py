"""Audit group (proposal Section 3): audit_log, security_events.

audit_log follows the proposal's DDL column for column, plus actor_role and object_type
(the Section 3 summary lists "role" and "object"). It is append-only and hash-chained:

    row_hash = SHA-256(prev_hash || payload(row))

The PostgreSQL trigger in migration 0002 assigns id, occurred_at, prev_hash and row_hash
itself, under a transaction-level advisory lock, so the application can neither forge a hash
nor fork the chain with concurrent inserts. lms_app has no UPDATE/DELETE/TRUNCATE on the
table, and a second trigger rejects modification even by the table owner.
`manage.py verify_audit_chain` (daily via Celery Beat) recomputes the chain.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models.functions import Now

from core.models import BaseModel

GENESIS_HASH = "0" * 64


class AppendOnlyError(Exception):
    pass


class AuditLogOutcome(models.TextChoices):
    SUCCESS = "success", "Success"
    DENIED = "denied", "Denied"
    ERROR = "error", "Error"


class AuditLog(models.Model):
    Outcome = AuditLogOutcome

    id = models.BigAutoField(primary_key=True)
    occurred_at = models.DateTimeField(db_default=Now(), editable=False)
    actor_id = models.UUIDField(null=True, blank=True)  # no FK: the trail must outlive accounts
    actor_role = models.CharField(max_length=50, blank=True, default="")
    action = models.CharField(max_length=100)  # e.g. "grade.release"
    object_type = models.CharField(max_length=100, blank=True, default="")
    object_id = models.UUIDField(null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)  # PostgreSQL INET
    outcome = models.CharField(max_length=10, choices=Outcome.choices)
    details = models.JSONField(null=True, blank=True)  # JSONB; never secrets (masked first)
    prev_hash = models.CharField(max_length=64, default="", editable=False)  # set by trigger
    row_hash = models.CharField(max_length=64, default="", editable=False)  # set by trigger

    class Meta:
        db_table = "audit_log"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["occurred_at"], name="audit_log_time_idx"),
            models.Index(fields=["actor_id", "occurred_at"], name="audit_log_actor_idx"),
            models.Index(fields=["action"], name="audit_log_action_idx"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(outcome__in=AuditLogOutcome.values), name="audit_log_outcome_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(prev_hash__regex=r"^[0-9a-f]{64}$"), name="audit_log_prev_hex"
            ),
            models.CheckConstraint(
                condition=models.Q(row_hash__regex=r"^[0-9a-f]{64}$"), name="audit_log_row_hex"
            ),
        ]

    def __str__(self) -> str:
        return f"#{self.id} {self.action} {self.outcome}"

    # Python-side guard in addition to the database ones: saving an existing row or deleting
    # one is a programming error, never a feature.
    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AppendOnlyError("audit_log rows cannot be modified")
        # Plain INSERT: never let Django try "UPDATE first" (lms_app has no UPDATE right here).
        kwargs["force_insert"] = True
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyError("audit_log rows cannot be deleted")


class SecurityEventType(models.TextChoices):
    LOGIN_FAILED = "login_failed", "Failed login"
    LOCKOUT = "lockout", "Account locked out"
    MFA_FAILED = "mfa_failed", "Failed MFA code"
    PERMISSION_DENIED = "permission_denied", "Permission denied"
    NEW_DEVICE = "new_device", "Login from a new device"
    PASSWORD_CHANGED = "password_changed", "Password changed"
    MFA_CHANGED = "mfa_changed", "MFA settings changed"
    PRIVILEGED_ROLE_GRANTED = "privileged_role_granted", "Privileged role granted"
    AUDIT_CHAIN_BROKEN = "audit_chain_broken", "Audit-log hash chain broken"
    MALWARE_DETECTED = "malware_detected", "Malware detected in upload"


class SecurityEventSeverity(models.TextChoices):
    INFO = "info", "Info"
    WARNING = "warning", "Warning"
    CRITICAL = "critical", "Critical"


class SecurityEvent(BaseModel):
    Type = SecurityEventType

    Severity = SecurityEventSeverity

    event_type = models.CharField(max_length=30, choices=Type.choices)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.WARNING)
    occurred_at = models.DateTimeField(db_default=Now(), editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="security_events",
    )
    username_attempted = models.CharField(max_length=150, blank=True, default="")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True, default="")
    details = models.JSONField(null=True, blank=True)

    class Meta:
        db_table = "security_events"
        ordering = ["-occurred_at"]
        indexes = [
            models.Index(fields=["event_type", "occurred_at"], name="security_events_type_idx"),
            models.Index(fields=["ip_address", "occurred_at"], name="security_events_ip_idx"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(event_type__in=SecurityEventType.values), name="security_events_type_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(severity__in=SecurityEventSeverity.values),
                name="security_events_severity_valid",
            ),
        ]
