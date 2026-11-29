"""Granting and revoking roles (proposal 2.1: every grant or revocation is audited).

Who may assign what (Section 2.2 / 2.4, "Role assignments" row):
    System Administrator   any staff role (institution-wide), never Student
    Dean                   Head of Department, within their faculty
    Head of Department     Lecturer / Teaching Assistant, for offerings in their department
    Registrar              Student
Nobody may grant or revoke their own roles (separation of duties).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from audit import services as audit
from audit.models import SecurityEvent

from . import access, catalogue
from .models import Role, UserRole

ASSIGNER_PERMISSION = {
    "student": "role.assign_student",
    "head_of_department": "role.appoint_hod",
    "lecturer": "role.assign_dept_staff",
    "ta": "role.assign_dept_staff",
}


@dataclass(frozen=True)
class ScopeRef:
    scope_type: str
    scope_id: object = None


def resolve_scope_object(scope: ScopeRef):
    """The object a scope points at (for scope checks of the assigner), or None for global."""
    from accounts.models import User
    from courses.models import CourseOffering
    from organisation.models import Department, Faculty, Programme

    model = {
        catalogue.FACULTY: Faculty,
        catalogue.DEPARTMENT: Department,
        catalogue.PROGRAMME: Programme,
        catalogue.OFFERING: CourseOffering,
        catalogue.STUDENT: User,
    }.get(scope.scope_type)
    if model is None:
        return None
    obj = model.objects.filter(pk=scope.scope_id).first()
    if obj is None:
        raise ValidationError("The selected scope does not exist.")
    return obj


def can_assign(actor, role_code: str, scope: ScopeRef) -> bool:
    if role_code not in catalogue.ROLE_BY_CODE:
        return False
    target = resolve_scope_object(scope)
    special = ASSIGNER_PERMISSION.get(role_code)
    if special and access.has_perm(actor, special, target):
        return True
    # The System Administrator assigns any staff role (but not Student: that is the Registrar's).
    return role_code != "student" and access.has_perm(actor, "role.assign_staff", access.INSTITUTION)


def _validate(user, role_code: str, scope: ScopeRef) -> None:
    definition = catalogue.ROLE_BY_CODE.get(role_code)
    if definition is None:
        raise ValidationError("Unknown role.")
    if scope.scope_type not in definition.scopes:
        raise ValidationError(f"{definition.name} can only be granted for: {', '.join(definition.scopes)}.")
    if role_code in catalogue.SELF_SCOPED and scope.scope_id != user.pk:
        raise ValidationError(f"{definition.name} is always scoped to the person themself.")


@transaction.atomic
def grant_role(
    *,
    actor,
    user,
    role_code: str,
    scope: ScopeRef,
    reason: str,
    expires_at: datetime | None = None,
    request=None,
) -> UserRole:
    if actor is not None and actor.pk == user.pk:
        raise PermissionDenied("You cannot grant roles to yourself.")
    _validate(user, role_code, scope)
    if actor is not None and not can_assign(actor, role_code, scope):
        raise PermissionDenied(f"role.grant.{role_code}")
    if not reason.strip():
        raise ValidationError("A reason is required.")
    role = Role.objects.get(code=role_code)
    grant = UserRole.objects.create(
        user=user,
        role=role,
        scope_type=scope.scope_type,
        scope_id=None if scope.scope_type == catalogue.GLOBAL else scope.scope_id,
        granted_by=actor,
        expires_at=expires_at,
        reason=reason.strip(),
    )
    audit.record(
        "role.grant",
        actor=actor,
        obj=user,
        request=request,
        details={
            "role": role_code,
            "scope_type": scope.scope_type,
            "scope_id": str(scope.scope_id) if scope.scope_id else None,
            "reason": reason.strip(),
        },
    )
    if role.is_privileged:
        from accounts.services import alert, security_event

        security_event(
            SecurityEvent.Type.PRIVILEGED_ROLE_GRANTED,
            request,
            user=user,
            severity="warning",
            role=role_code,
            granted_by=str(actor.pk) if actor else "system",
        )
        alert(user, "role_granted", request, role=role.name)
    access.forget_grants(user)
    _sync_staff(user)
    return grant


@transaction.atomic
def revoke_role(*, actor, grant: UserRole, reason: str, request=None) -> None:
    if grant.revoked_at is not None:
        return
    if actor is not None and actor.pk == grant.user_id:
        raise PermissionDenied("You cannot revoke your own roles.")
    scope = ScopeRef(grant.scope_type, grant.scope_id)
    if actor is not None and not can_assign(actor, grant.role.code, scope):
        raise PermissionDenied(f"role.revoke.{grant.role.code}")
    if not reason.strip():
        raise ValidationError("A reason is required.")
    grant.revoked_at = timezone.now()
    grant.revoked_by = actor
    grant.reason = f"{grant.reason}\nRevoked: {reason.strip()}"
    grant.save(update_fields=["revoked_at", "revoked_by", "reason", "updated_at"])
    audit.record(
        "role.revoke",
        actor=actor,
        obj=grant.user,
        request=request,
        details={"role": grant.role.code, "scope_type": grant.scope_type, "reason": reason.strip()},
    )
    access.forget_grants(grant.user)
    _sync_staff(grant.user)


def _sync_staff(user) -> None:
    """Keep course_staff (Phase 4) and advising_links (Phase 7) in step with the role grants."""
    from attendance.services import sync_advising_links
    from courses.services import sync_course_staff

    sync_course_staff(user)
    sync_advising_links(user)


def bootstrap_sysadmin(user, *, reason: str) -> UserRole:
    """First System Administrator, from the command line only (there is nobody to grant it yet)."""
    return grant_role(
        actor=None, user=user, role_code="sysadmin", scope=ScopeRef(catalogue.GLOBAL), reason=reason
    )
