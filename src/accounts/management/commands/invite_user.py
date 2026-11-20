"""Create (or re-invite) an account and e-mail a single-use 30-minute "choose your password"
link. Until Phase 3 adds the registrar's screens, this is how accounts are created."""

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import User
from accounts.services import send_invitation


class Command(BaseCommand):
    help = "Create an account with no password and e-mail the activation link."

    def add_arguments(self, parser):
        parser.add_argument("university_id")
        parser.add_argument("--email", help="required when creating a new account")
        parser.add_argument("--name", default="")
        parser.add_argument("--base-url", help="public URL used in the link (default SENTINEL_PUBLIC_URL)")

    def handle(self, *args, university_id, email, name, base_url, **options):
        with transaction.atomic():
            user = User.objects.filter(university_id=university_id).first()
            if user is None:
                if not email:
                    raise CommandError("--email is required for a new account")
                user = User.objects.create_user(university_id, email, None, name=name or university_id)
                self.stdout.write(f"Created {university_id}")
            elif user.has_usable_password():
                raise CommandError("This account already has a password; use the password-reset page.")
            send_invitation(user, base_url=base_url)
        self.stdout.write(self.style.SUCCESS(f"Invitation e-mail queued for {user.email}"))
