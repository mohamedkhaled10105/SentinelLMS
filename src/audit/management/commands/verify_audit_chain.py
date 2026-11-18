from django.core.management.base import BaseCommand, CommandError

from audit.services import verify_and_alert


class Command(BaseCommand):
    help = "Recompute the audit_log hash chain; exit 1 and record a critical security event if it is broken."

    def handle(self, *args, **options):
        report = verify_and_alert()
        if not report.ok:
            for row_id, problem in report.problems[:20]:
                self.stderr.write(f"  row {row_id}: {problem}")
            raise CommandError(f"Audit chain BROKEN: {len(report.problems)} problem(s) in {report.rows} rows")
        self.stdout.write(
            self.style.SUCCESS(
                f"Audit chain OK: {report.rows} rows, head #{report.head_id} {report.head_hash[:16]}..."
            )
        )
