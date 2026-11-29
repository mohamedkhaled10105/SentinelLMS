"""Background privacy jobs (Celery)."""

from __future__ import annotations

from celery import shared_task
from django.db import transaction


@shared_task(name="privacy.tasks.build_export", acks_late=True)
def build_export(dsr_id: str) -> None:
    from . import services
    from .models import DataSubjectRequest

    dsr = DataSubjectRequest.objects.select_related("user").get(pk=dsr_id)
    services.write_export(dsr)


@shared_task(name="privacy.tasks.retention")
def retention() -> dict:
    from dataclasses import asdict

    from .retention import run

    return asdict(run(dry_run=False))


@shared_task(name="privacy.tasks.breach_deadlines")
def breach_deadlines() -> int:
    """Hourly: warn the DPO and the Security Officer when a breach that must be notified has
    24 hours or less left on its 72-hour clock."""
    from accounts.services import alert

    from . import services

    sent = 0
    with transaction.atomic():
        for breach in services.breaches_needing_alert():
            deadline = breach.deadline.strftime("%d %b %Y %H:%M UTC")
            for person in services.privacy_contacts():
                alert(person, "breach_deadline", title=breach.title, deadline=deadline)
            breach.deadline_alert_sent = True
            breach.save(update_fields=["deadline_alert_sent", "updated_at"])
            sent += 1
    return sent
