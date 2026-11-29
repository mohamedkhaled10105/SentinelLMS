"""Phases 7+8: attendance.read_own (students), privacy.manage_breaches (DPO, Security Officer),
privacy.request_own for every account (staff have data-subject rights too)."""

from django.db import migrations


def sync(apps, schema_editor):
    from rbac.sync import sync_catalogue

    sync_catalogue(
        apps.get_model("rbac", "Role"),
        apps.get_model("rbac", "Permission"),
        apps.get_model("rbac", "RolePermission"),
    )


class Migration(migrations.Migration):
    dependencies = [("rbac", "0004_course_propose")]
    operations = [migrations.RunPython(sync, migrations.RunPython.noop)]
