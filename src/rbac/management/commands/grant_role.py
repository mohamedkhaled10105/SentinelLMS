"""Grant a role from the server command line. Needed once, to create the first System
Administrator (nobody exists yet who could grant it in the web interface). Every use is audited
with no actor ("system"), so it stands out in the audit log; day-to-day grants go through the
web page, where separation-of-duties rules apply."""

from django.core.management.base import BaseCommand, CommandError

from accounts.models import User
from rbac import catalogue
from rbac.forms import GrantForm
from rbac.services import ScopeRef, grant_role


class Command(BaseCommand):
    help = "Grant a role (e.g. the first sysadmin). Usage: grant_role <university_id> <role> --reason '...'"

    def add_arguments(self, parser):
        parser.add_argument("university_id")
        parser.add_argument("role", choices=sorted(catalogue.ROLE_BY_CODE))
        parser.add_argument("--scope-type", default=catalogue.GLOBAL)
        parser.add_argument(
            "--scope-ref", default="", help="faculty/department/programme code, offering ID or university ID"
        )
        parser.add_argument("--reason", required=True)

    def handle(self, *args, university_id, role, scope_type, scope_ref, reason, **options):
        user = User.objects.filter(university_id=university_id).first()
        if user is None:
            raise CommandError("No such account.")
        if role in catalogue.SELF_SCOPED:
            scope = ScopeRef(catalogue.STUDENT, user.pk)
        else:
            try:
                scope = ScopeRef(scope_type, GrantForm._resolve(scope_type, scope_ref))
            except Exception as exc:
                raise CommandError(str(exc)) from None
        grant_role(actor=None, user=user, role_code=role, scope=scope, reason=f"[command line] {reason}")
        self.stdout.write(
            self.style.SUCCESS(f"Granted {catalogue.ROLE_BY_CODE[role].name} to {university_id}.")
        )
