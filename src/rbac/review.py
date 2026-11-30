"""Quarterly access review by Heads of Department (proposal 5.6: "Heads of Department review access
every quarter"). The Head of Department sees every active Lecturer/TA grant on the offerings of
their department, confirms or revokes each one, and closes the review. The audit log is the
record: no extra table is needed (the date of the last review is the last `access.review_complete`
entry for that department)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from django.utils import timezone

from audit import services as audit
from audit.models import AuditLog

from . import catalogue
from .models import UserRole

REVIEW_EVERY = timedelta(days=90)
REVIEWED_ROLES = ("lecturer", "ta")


@dataclass
class ReviewRow:
    grant: UserRole
    offering: object
    confirmed_at: object


def department_grants(department):
    from courses.models import CourseOffering

    offerings = {
        o.pk: o
        for o in CourseOffering.objects.filter(course__department=department).select_related("course", "term")
    }
    grants = (
        UserRole.objects.filter(
            revoked_at__isnull=True,
            role__code__in=REVIEWED_ROLES,
            scope_type=catalogue.OFFERING,
            scope_id__in=list(offerings),
        )
        .select_related("user", "role", "granted_by")
        .order_by("user__name")
    )
    confirmed = {
        row["object_id"]: row["occurred_at"]
        for row in AuditLog.objects.filter(
            action="access.review_confirm", object_id__in=[g.pk for g in grants]
        )
        .order_by("occurred_at")
        .values("object_id", "occurred_at")
    }
    return [ReviewRow(g, offerings[g.scope_id], confirmed.get(g.pk)) for g in grants]


def last_review(department):
    return (
        AuditLog.objects.filter(action="access.review_complete", object_id=department.pk)
        .order_by("-occurred_at")
        .values_list("occurred_at", flat=True)
        .first()
    )


def due(department) -> bool:
    last = last_review(department)
    return last is None or timezone.now() - last > REVIEW_EVERY


def confirm(*, actor, grant: UserRole, request=None) -> None:
    audit.record(
        "access.review_confirm",
        actor=actor,
        obj=grant,
        request=request,
        details={"user": grant.user.university_id, "role": grant.role.code},
    )


def complete(*, actor, department, request=None) -> dict:
    rows = department_grants(department)
    since = last_review(department)
    unreviewed = [r for r in rows if r.confirmed_at is None or (since and r.confirmed_at < since)]
    if unreviewed:
        from django.core.exceptions import ValidationError

        raise ValidationError(f"Confirm or revoke every grant first ({len(unreviewed)} still to review).")
    summary = {"grants": len(rows)}
    audit.record("access.review_complete", actor=actor, obj=department, request=request, details=summary)
    return summary
