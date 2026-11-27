"""Malware scanning of uploads (proposal 5.2 and 5.5): every new file is scanned by ClamAV in the
background; only a clean file is released. Infected files are deleted, a critical security event
is raised and the Information Security Officer is e-mailed."""

from __future__ import annotations

import logging
import os

from celery import shared_task
from django.db import transaction
from django.utils import timezone

from . import clamd, uploads
from .models import StoredFile

logger = logging.getLogger("sentinel.uploads")
MAX_RETRIES = 5


@shared_task(bind=True, name="content.tasks.scan_file", acks_late=True, max_retries=MAX_RETRIES)
def scan_file(self, file_id: str) -> str:
    with transaction.atomic():
        f = StoredFile.objects.select_for_update().filter(pk=file_id).first()
        if f is None or f.scan_status != StoredFile.ScanStatus.PENDING:
            return "skipped"
        src = uploads.quarantine_path(f)
        if not src.exists():
            _finish(f, StoredFile.ScanStatus.ERROR)
            logger.error("quarantined file missing", extra={"file_id": str(f.pk)})
            return "missing"
        try:
            result = clamd.scan_file(src)
        except clamd.ClamdUnavailable as exc:
            if self.request.retries >= MAX_RETRIES:
                _finish(f, StoredFile.ScanStatus.ERROR)  # stays undownloadable
                logger.error("scan failed permanently", extra={"file_id": str(f.pk), "error": str(exc)})
                return "error"
            # 30 s, 60 s, 120 s ... (clamd may still be loading its signature database)
            raise self.retry(exc=exc, countdown=30 * 2**self.request.retries) from exc

        if result.infected:
            _quarantine_infected(f, result.signature)
            return "infected"
        dst = uploads.clean_path(f)
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(src, dst)  # same file system: atomic move out of quarantine
        _finish(f, StoredFile.ScanStatus.CLEAN)
        return "clean"


def _finish(f: StoredFile, status: str) -> None:
    f.scan_status = status
    f.scanned_at = timezone.now()
    f.save(update_fields=["scan_status", "scanned_at", "updated_at"])


def _quarantine_infected(f: StoredFile, signature: str) -> None:
    from accounts.services import alert, security_event
    from audit import services as audit
    from audit.models import SecurityEvent
    from rbac.models import UserRole

    uploads.remove_bytes(f)
    _finish(f, StoredFile.ScanStatus.INFECTED)
    uploader = f.uploaded_by
    security_event(
        SecurityEvent.Type.MALWARE_DETECTED,
        user=uploader,
        severity="critical",
        signature=signature,
        file_id=str(f.pk),
        sha256=f.sha256,
    )
    audit.record(
        "file.infected",
        actor=None,
        obj=f,
        details={
            "signature": signature,
            "sha256": f.sha256,
            "uploaded_by": getattr(uploader, "university_id", ""),
        },
    )
    officers = {
        g.user
        for g in UserRole.objects.filter(
            role__code="security_officer", revoked_at__isnull=True
        ).select_related("user")
        if g.user.is_active
    }
    for officer in officers:
        alert(
            officer,
            "malware_detected",
            signature=signature,
            uploader=getattr(uploader, "university_id", "unknown"),
            sha256=f.sha256,
        )
