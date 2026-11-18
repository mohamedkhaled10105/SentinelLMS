"""Access group (proposal Section 3): roles, permissions, role_permissions, user_roles.

Scoped RBAC: a role is granted *for a scope* (the whole university, one faculty, one
department, one programme, one course offering or one advisee), so a Head of Department of
Computer Science gets nothing in Business. The 15 roles and their permissions are seeded and
enforced in Phase 3.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel


class Role(BaseModel):
    code = models.SlugField(max_length=50, unique=True)  # e.g. "lecturer", "registrar"
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    is_privileged = models.BooleanField(default=False)  # admin-like powers: extra monitoring
    requires_mfa = models.BooleanField(default=False)  # mandatory for all staff roles
    session_idle_minutes = models.PositiveSmallIntegerField(default=60)

    class Meta:
        db_table = "roles"
        ordering = ["code"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(is_privileged=False) | models.Q(requires_mfa=True),
                name="roles_privileged_requires_mfa",
            ),
            models.CheckConstraint(
                condition=models.Q(session_idle_minutes__gte=5, session_idle_minutes__lte=60),
                name="roles_idle_timeout_range",
            ),
        ]

    def __str__(self) -> str:
        return self.code


class Permission(BaseModel):
    codename = models.CharField(max_length=100, unique=True)  # e.g. "grade.release"
    description = models.CharField(max_length=255, blank=True)

    class Meta:
        db_table = "permissions"
        ordering = ["codename"]
        constraints = [
            # resource.action, lower-case: keeps permission names predictable for code review.
            models.CheckConstraint(
                condition=models.Q(codename__regex=r"^[a-z_]+\.[a-z_]+$"), name="permissions_codename_format"
            ),
        ]

    def __str__(self) -> str:
        return self.codename


class RolePermission(BaseModel):
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.ForeignKey(Permission, on_delete=models.CASCADE, related_name="role_permissions")

    class Meta:
        db_table = "role_permissions"
        constraints = [
            models.UniqueConstraint(fields=["role", "permission"], name="role_permissions_unique"),
        ]


class ScopeType(models.TextChoices):
    GLOBAL = "global", "Whole university"
    FACULTY = "faculty", "Faculty"
    DEPARTMENT = "department", "Department"
    PROGRAMME = "programme", "Programme"
    OFFERING = "offering", "Course offering"
    STUDENT = "student", "Single student (e.g. advisee, own child)"


class UserRole(BaseModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="user_roles")
    role = models.ForeignKey(Role, on_delete=models.PROTECT, related_name="user_roles")
    scope_type = models.CharField(max_length=20, choices=ScopeType.choices, default=ScopeType.GLOBAL)
    scope_id = models.UUIDField(null=True, blank=True)
    granted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    reason = models.TextField(blank=True)

    class Meta:
        db_table = "user_roles"
        indexes = [models.Index(fields=["user", "revoked_at"], name="user_roles_active_idx")]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(scope_type__in=ScopeType.values), name="user_roles_scope_type_valid"
            ),
            # A global grant has no scope object; every other grant must name one.
            models.CheckConstraint(
                condition=(
                    models.Q(scope_type=ScopeType.GLOBAL, scope_id__isnull=True)
                    | (~models.Q(scope_type=ScopeType.GLOBAL) & models.Q(scope_id__isnull=False))
                ),
                name="user_roles_scope_consistent",
            ),
            models.CheckConstraint(
                condition=models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=models.F("created_at")),
                name="user_roles_expiry_after_grant",
            ),
            # Only one live grant of the same role for the same scope.
            models.UniqueConstraint(
                fields=["user", "role", "scope_type", "scope_id"],
                condition=models.Q(revoked_at__isnull=True),
                nulls_distinct=False,
                name="user_roles_one_active_grant",
            ),
        ]
