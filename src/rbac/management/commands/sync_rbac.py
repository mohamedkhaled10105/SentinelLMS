from django.core.management.base import BaseCommand
from django.db import transaction

from rbac.models import Permission, Role, RolePermission
from rbac.sync import sync_catalogue


class Command(BaseCommand):
    help = "Bring roles, permissions and role_permissions in line with rbac/catalogue.py."

    def handle(self, *args, **options):
        with transaction.atomic():
            counts = sync_catalogue(Role, Permission, RolePermission)
        c = counts
        msg = f"{c['roles']} roles, {c['permissions']} permissions, {c['links']} role-permission links"
        self.stdout.write(self.style.SUCCESS(msg))
