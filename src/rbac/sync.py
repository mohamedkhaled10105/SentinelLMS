"""Copy rbac.catalogue into the database. Idempotent; used by migration 0002 and `sync_rbac`."""

from __future__ import annotations

from . import catalogue


def sync_catalogue(Role, Permission, RolePermission) -> dict[str, int]:
    """Models are passed in so the migration can use its historical versions."""
    perms = {}
    for codename, description in catalogue.PERMISSIONS.items():
        perms[codename], _ = Permission.objects.update_or_create(
            codename=codename, defaults={"description": description}
        )
    Permission.objects.exclude(codename__in=catalogue.PERMISSIONS).delete()

    links = 0
    for r in catalogue.ROLES:
        role, _ = Role.objects.update_or_create(
            code=r.code,
            defaults={
                "name": r.name,
                "description": r.description,
                "is_privileged": r.privileged,
                "requires_mfa": True,  # MFA for every account (decision of 19 Nov 2026)
                "session_idle_minutes": r.idle_minutes,
            },
        )
        wanted = {perms[c].pk for c in r.permissions}
        RolePermission.objects.filter(role=role).exclude(permission_id__in=wanted).delete()
        have = set(RolePermission.objects.filter(role=role).values_list("permission_id", flat=True))
        RolePermission.objects.bulk_create(
            [RolePermission(role=role, permission_id=p) for p in wanted - have]
        )
        links += len(wanted)
    return {"roles": len(catalogue.ROLES), "permissions": len(perms), "links": links}
