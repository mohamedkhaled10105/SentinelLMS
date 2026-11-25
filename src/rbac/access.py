"""Scoped permission checks (proposal Section 2.1: least privilege, default deny, server-side
checks on every view and object, scope-filtered queries against IDOR).

    has_perm(user, "grade.release", offering)   -> bool
    require(request, "grade.release", offering)  -> raises PermissionDenied (and logs it)
    offering_filter(user, "material.read")       -> Q for CourseOffering querysets

A permission is granted only if the user holds an ACTIVE grant (not revoked, not expired,
MFA enrolled, and for staff roles the security-awareness page acknowledged) of a role that
has the permission, AND the grant's scope covers the object:

    global      everything
    faculty     objects in that faculty
    department  objects in that department (courses, offerings, their content)
    programme   objects in that programme
    offering    that course offering and everything in it
    student     that person's own records; for the Student role also the offerings
                they are enrolled in (but never other students' records)
"""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.utils import timezone

from . import catalogue


@dataclass(frozen=True)
class Target:
    faculty_id: object = None
    department_id: object = None
    programme_id: object = None
    offering_id: object = None
    student_id: object = None


INSTITUTION = Target()  # institution-level actions: only global grants cover them


@dataclass(frozen=True)
class Grant:
    role: str
    scope_type: str
    scope_id: object
    perms: frozenset


def target_for(obj) -> Target:
    """Work out where an object sits in the organisation."""
    if obj is None:
        return INSTITUTION
    if isinstance(obj, Target):
        return obj
    from accounts.models import User
    from courses.models import Course, CourseOffering
    from organisation.models import Department, Faculty, Programme

    if isinstance(obj, User):
        return Target(student_id=obj.pk)
    if isinstance(obj, Faculty):
        return Target(faculty_id=obj.pk)
    if isinstance(obj, Department):
        return Target(faculty_id=obj.faculty_id, department_id=obj.pk)
    if isinstance(obj, Programme):
        return Target(
            faculty_id=obj.department.faculty_id, department_id=obj.department_id, programme_id=obj.pk
        )
    if isinstance(obj, Course):
        return Target(faculty_id=obj.department.faculty_id, department_id=obj.department_id)
    if isinstance(obj, CourseOffering):
        dept = obj.course.department
        return Target(faculty_id=dept.faculty_id, department_id=dept.pk, offering_id=obj.pk)
    # Objects that belong to an offering (directly, via a module, assignment or quiz) and/or a student.
    offering = None
    for path in ("offering", "module.offering", "assignment.offering", "quiz.offering", "thread.offering"):
        node = obj
        for part in path.split("."):
            node = getattr(node, part, None)
            if node is None:
                break
        if node is not None:
            offering = node
            break
    base = target_for(offering) if offering is not None else INSTITUTION
    return Target(
        faculty_id=base.faculty_id,
        department_id=base.department_id,
        programme_id=base.programme_id,
        offering_id=base.offering_id,
        student_id=getattr(obj, "student_id", None),
    )


# --------------------------------------------------------------------------- grants
def awareness_acknowledged(user) -> bool:
    from privacy.models import Consent

    return Consent.objects.filter(
        user=user,
        purpose="security_awareness",
        policy_version=settings.SECURITY_AWARENESS_VERSION,
        withdrawn_at__isnull=True,
    ).exists()


def active_grants(user) -> list[Grant]:
    """The user's usable grants, cached on the user object for the rest of the request."""
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return []
    cached = getattr(user, "_sentinel_grants", None)
    if cached is not None:
        return cached
    from .models import RolePermission, UserRole

    now = timezone.now()
    rows = list(
        UserRole.objects.filter(user=user, revoked_at__isnull=True)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        .select_related("role")
    )
    perms_by_role: dict = {}
    for role_id, codename in RolePermission.objects.filter(role_id__in={r.role_id for r in rows}).values_list(
        "role_id", "permission__codename"
    ):
        perms_by_role.setdefault(role_id, set()).add(codename)
    aware = None
    grants = []
    for row in rows:
        if row.role.requires_mfa and not user.mfa_enabled:
            continue  # proposal 2.1: MFA is mandatory for staff roles
        definition = catalogue.ROLE_BY_CODE.get(row.role.code)
        if definition is not None and definition.staff:
            if aware is None:
                aware = awareness_acknowledged(user)
            if not aware:
                continue  # proposal 7: awareness page must be read before staff roles activate
        grants.append(
            Grant(row.role.code, row.scope_type, row.scope_id, frozenset(perms_by_role.get(row.role_id, ())))
        )
    user._sentinel_grants = grants
    return grants


def forget_grants(user) -> None:
    if hasattr(user, "_sentinel_grants"):
        del user._sentinel_grants


def _enrolled_offerings(user) -> set:
    cached = getattr(user, "_sentinel_enrolled", None)
    if cached is None:
        from courses.models import Enrolment

        cached = set(
            Enrolment.objects.filter(student=user, status=Enrolment.Status.ENROLLED).values_list(
                "offering_id", flat=True
            )
        )
        user._sentinel_enrolled = cached
    return cached


def _covers(grant: Grant, target: Target, user) -> bool:
    st = grant.scope_type
    if st == catalogue.GLOBAL:
        return True
    if st == catalogue.FACULTY:
        return target.faculty_id is not None and target.faculty_id == grant.scope_id
    if st == catalogue.DEPARTMENT:
        return target.department_id is not None and target.department_id == grant.scope_id
    if st == catalogue.PROGRAMME:
        return target.programme_id is not None and target.programme_id == grant.scope_id
    if st == catalogue.OFFERING:
        return target.offering_id is not None and target.offering_id == grant.scope_id
    if st == catalogue.STUDENT:
        if target.student_id is not None:
            return target.student_id == grant.scope_id  # only that person's records
        # A student (self-scope) reaches shared content of offerings they are enrolled in.
        return (
            grant.role == "student"
            and grant.scope_id == user.pk
            and target.offering_id is not None
            and target.offering_id in _enrolled_offerings(user)
        )
    return False


def has_perm(user, perm: str, obj=None) -> bool:
    """Default deny: True only if an active grant with `perm` covers the object."""
    target = target_for(obj)
    return any(perm in g.perms and _covers(g, target, user) for g in active_grants(user))


def has_any(user, perm: str) -> bool:
    """Does the user hold `perm` anywhere? For menus only, never for object access."""
    return any(perm in g.perms for g in active_grants(user))


def require(request, perm: str, obj=None) -> None:
    if not has_perm(request.user, perm, obj):
        raise PermissionDenied(perm)  # logged by rbac.middleware.DenialLoggingMiddleware


def log_denied(request, perm: str, obj=None) -> None:
    """Record a refusal. Must run OUTSIDE the request transaction (see rbac.middleware):
    with ATOMIC_REQUESTS a refused request is rolled back, and the record with it."""
    from accounts.services import security_event
    from audit import services as audit
    from audit.models import AuditLog, SecurityEvent

    user = request.user if request.user.is_authenticated else None
    security_event(
        SecurityEvent.Type.PERMISSION_DENIED,
        request,
        user=user,
        severity="info",
        permission=perm,
        path=request.path[:200],
    )
    audit.record(
        perm,
        outcome=AuditLog.Outcome.DENIED,
        actor=user,
        obj=obj if hasattr(obj, "_meta") else None,
        request=request,
    )


def offering_filter(user, perm: str) -> Q:
    """Q() for CourseOffering querysets: only offerings the user may act on with `perm`."""
    q = Q(pk__in=[])
    for g in active_grants(user):
        if perm not in g.perms:
            continue
        if g.scope_type == catalogue.GLOBAL:
            return Q()
        if g.scope_type == catalogue.FACULTY:
            q |= Q(course__department__faculty_id=g.scope_id)
        elif g.scope_type == catalogue.DEPARTMENT:
            q |= Q(course__department_id=g.scope_id)
        elif g.scope_type == catalogue.OFFERING:
            q |= Q(pk=g.scope_id)
        elif g.scope_type == catalogue.STUDENT and g.role == "student" and g.scope_id == user.pk:
            q |= Q(pk__in=_enrolled_offerings(user))
    return q
