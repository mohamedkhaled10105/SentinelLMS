from celery import shared_task

from .services import verify_and_alert


@shared_task(name="audit.tasks.verify_audit_chain")
def verify_audit_chain() -> dict:
    """Daily (Celery Beat, 02:15 UTC): recompute the audit-log hash chain."""
    report = verify_and_alert()
    return {"ok": report.ok, "rows": report.rows, "head_id": report.head_id, "problems": len(report.problems)}
