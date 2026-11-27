"""Phase 4: add course.propose (Head of Department proposes draft courses; the Dean approves)."""

from django.db import migrations


def sync(apps, schema_editor):
    from rbac.sync import sync_catalogue

    sync_catalogue(
        apps.get_model("rbac", "Role"),
        apps.get_model("rbac", "Permission"),
        apps.get_model("rbac", "RolePermission"),
    )


class Migration(migrations.Migration):
    dependencies = [("rbac", "0003_scope_label_no_parent")]
    operations = [migrations.RunPython(sync, migrations.RunPython.noop)]
