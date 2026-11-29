from dataclasses import asdict

from django.core.management.base import BaseCommand

from privacy.retention import run


class Command(BaseCommand):
    help = "Apply the retention schedule (storage limitation). Use --dry-run to only count."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, dry_run=False, **options):
        report = run(dry_run=dry_run)
        for key, value in asdict(report).items():
            self.stdout.write(f"{key}: {value}")
