"""Seed the 15 roles and their permissions (proposal Section 2) from rbac.catalogue."""

from django.db import migrations


def seed(apps, schema_editor):
    from rbac.sync import sync_catalogue

    sync_catalogue(apps.get_model("rbac", "Role"), apps.get_model("rbac", "Permission"),
                   apps.get_model("rbac", "RolePermission"))


class Migration(migrations.Migration):
    dependencies = [("rbac", "0001_initial")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
