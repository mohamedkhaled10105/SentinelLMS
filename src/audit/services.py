"""Writing to and verifying the hash-chained audit log."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field

from django.db import connections

from core.logging import mask
from core.net import client_ip

from .models import GENESIS_HASH, AuditLog, SecurityEvent

logger = logging.getLogger("sentinel.audit")

_SENSITIVE_DETAIL_KEYS = (
    "password", "secret", "token", "otp", "mfa_code", "recovery_code", "national_id", "phone", "api_key",
)


def _clean_details(value):
    """Drop values under sensitive-looking keys and mask strings, recursively."""
    if isinstance(value, dict):
        return {
            k: "[REDACTED]" if any(s in str(k).lower() for s in _SENSITIVE_DETAIL_KEYS) else _clean_details(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_clean_details(v) for v in value]
    if isinstance(value, str):
        return mask(value)
    return value


def record(
    action: str,
    *,
    outcome: str = AuditLog.Outcome.SUCCESS,
    actor=None,
    actor_role: str = "",
    obj=None,
    request=None,
    ip: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Append one entry. The database trigger fills id, time, prev_hash and row_hash."""
    if actor is None and request is not None and getattr(request, "user", None) is not None:
        actor = request.user if request.user.is_authenticated else None
    if ip is None and request is not None:
        ip = client_ip(request)
    entry = AuditLog(
        actor_id=getattr(actor, "pk", None),
        actor_role=actor_role,
        action=action,
        object_type=obj._meta.label_lower if obj is not None else "",
        object_id=getattr(obj, "pk", None) if obj is not None else None,
        ip_address=ip,
        outcome=outcome,
        details=_clean_details(details) if details else None,
    )
    entry.save()
    # Phase 11: mirror the action (not its details, which can hold personal data) to the log
    # stream, so Loki has the same timeline as the hash-chained table and alerts can use it.
    logger.info(
        "audit",
        extra={
            "action": action,
            "outcome": outcome,
            "actor_id": str(entry.actor_id) if entry.actor_id else None,
            "object_type": entry.object_type,
            "ip": ip,
        },
    )
    return entry


@dataclass
class ChainReport:
    rows: int = 0
    head_id: int | None = None
    head_hash: str = GENESIS_HASH
    problems: list[tuple[int, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_chain(using: str = "default") -> ChainReport:
    """Recompute every row_hash in Python and check every prev_hash link.

    Detects: an edited row (its own hash no longer matches), a deleted or inserted row in the
    middle (the next row's prev_hash no longer links). Deleting the newest rows is caught by
    comparing head_id/head_hash with the previous run's value, which is logged off-box (Loki).
    """
    report = ChainReport()
    expected_prev = GENESIS_HASH
    connection = connections[using]
    with connection.chunked_cursor() as cursor:
        cursor.execute(  # nosemgrep: sentinel-no-raw-sql  # needs the DB payload function; no user input
            "SELECT a.id, a.prev_hash, a.row_hash, audit_log_payload(a) FROM audit_log a ORDER BY a.id"
        )
        while batch := cursor.fetchmany(2000):
            for row_id, prev_hash, row_hash, payload in batch:
                report.rows += 1
                if prev_hash != expected_prev:
                    report.problems.append((row_id, "prev_hash does not link to the previous row"))
                computed = hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()
                if computed != row_hash:
                    report.problems.append((row_id, "row_hash does not match the row's contents"))
                expected_prev = row_hash
                report.head_id, report.head_hash = row_id, row_hash
    return report


def verify_and_alert(using: str = "default") -> ChainReport:
    """Run the verification, log the result, and raise a critical security event on failure."""
    report = verify_chain(using)
    log_extra = {"rows": report.rows, "head_id": report.head_id, "head_hash": report.head_hash}
    if report.ok:
        logger.info("audit_chain_verified", extra=log_extra)
    else:
        logger.critical("audit_chain_broken", extra={**log_extra, "problems": report.problems[:50]})
        SecurityEvent.objects.using(using).create(
            event_type=SecurityEvent.Type.AUDIT_CHAIN_BROKEN,
            severity=SecurityEvent.Severity.CRITICAL,
            details={"rows": report.rows, "problems": report.problems[:50]},
        )
    return report
