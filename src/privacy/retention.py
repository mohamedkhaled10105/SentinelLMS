"""Storage limitation (proposal Section 7: "submissions for the length of study + 1 year; grades
and transcripts permanently"). Runs nightly from Celery beat and by hand with
`manage.py retention --dry-run`. The audit log is never touched here: it is append-only in the
database and archived by the logging stack (Phase 11)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from audit import services as audit

SUBMISSION_YEARS = 1
MESSAGE_HIDDEN_DAYS = 30


@dataclass
class RetentionReport:
    expired_exports: int = 0
    deleted_messages: int = 0
    deleted_submissions: int = 0
    dry_run: bool = True


def _old_submissions():
    """Submissions (current and superseded) whose offering ended more than a year ago and whose
    grades are locked, so the marks are final and the file is no longer needed."""
    from assessments.models import Submission

    cutoff = timezone.localdate() - timedelta(days=365 * SUBMISSION_YEARS)
    return Submission.all_objects.filter(
        assignment__offering__term__end_date__lt=cutoff, assignment__sheet_locked_at__isnull=False
    ).select_related("file")


@transaction.atomic
def run(*, dry_run: bool = True) -> RetentionReport:
    from assessments.models import Submission
    from communication.models import Message
    from content import uploads
    from content.models import StoredFile

    from . import services
    from .models import DataSubjectRequest

    now = timezone.now()
    report = RetentionReport(dry_run=dry_run)

    exports = DataSubjectRequest.objects.exclude(export_name="").filter(export_expires_at__lte=now)
    report.expired_exports = exports.count()

    messages = Message.objects.filter(
        hidden_by_sender=True,
        hidden_by_recipient=True,
        updated_at__lt=now - timedelta(days=MESSAGE_HIDDEN_DAYS),
    )
    report.deleted_messages = messages.count()

    subs = list(_old_submissions())
    report.deleted_submissions = len(subs)

    if not dry_run:
        for dsr in exports:
            services.remove_export(dsr)
        messages.delete()
        file_ids = [s.file_id for s in subs]
        for s in subs:
            uploads.remove_bytes(s.file)
        Submission.all_objects.filter(pk__in=[s.pk for s in subs]).hard_delete()
        StoredFile.objects.filter(pk__in=file_ids).delete()
        audit.record("privacy.retention_run", actor=None, details=asdict(report))
    return report
