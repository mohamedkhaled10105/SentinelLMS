"""Privacy module (proposal Section 7; Egypt PDPL 151/2020, UK GDPR, FERPA).

* Optional consents can be given and withdrawn at any time (withdrawal as easy as giving).
* Data-subject requests (access, rectify, erase, object) are due in 30 days, the strictest of
  UK GDPR (one month) and FERPA (45 days). The DPO handles them, never their own request.
* An access request produces a ZIP copy of the person's data; erasure anonymises the account
  but keeps records the law requires (grades and transcripts: GDPR Art. 17(3)(b)).
* The breach register runs the 72-hour notification clock (GDPR Art. 33, PDPL).
"""

from __future__ import annotations

import json
import os
import secrets
import zipfile
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from audit import services as audit

from .models import Consent, DataSubjectRequest, PersonalDataBreach

DSR_DAYS = 30
EXPORT_DAYS = 7
OPTIONAL_PURPOSES = {
    "email_alerts": "E-mail me when a new announcement is posted in my courses",
}


# --------------------------------------------------------------------------- consents
def active_consents(user) -> set[str]:
    return set(Consent.objects.filter(user=user, withdrawn_at__isnull=True).values_list("purpose", flat=True))


def set_optional_consent(*, user, purpose: str, given: bool, request=None) -> None:
    if purpose not in OPTIONAL_PURPOSES:
        raise ValidationError("Unknown purpose.")
    now = timezone.now()
    current = Consent.objects.filter(user=user, purpose=purpose, withdrawn_at__isnull=True)
    if given and not current.exists():
        Consent.objects.create(
            user=user, purpose=purpose, policy_version=settings.PRIVACY_NOTICE_VERSION, given_at=now
        )
        audit.record(
            "privacy.consent_given", actor=user, obj=user, request=request, details={"purpose": purpose}
        )
    elif not given and current.exists():
        current.update(withdrawn_at=now, updated_at=now)
        audit.record(
            "privacy.consent_withdrawn", actor=user, obj=user, request=request, details={"purpose": purpose}
        )


# --------------------------------------------------------------------------- data-subject requests
def create_request(*, user, type: str, details: str, request=None) -> DataSubjectRequest:  # noqa: A002
    open_states = [DataSubjectRequest.Status.RECEIVED, DataSubjectRequest.Status.IN_PROGRESS]
    if DataSubjectRequest.objects.filter(user=user, type=type, status__in=open_states).exists():
        raise ValidationError("You already have an open request of this type.")
    dsr = DataSubjectRequest.objects.create(
        user=user, type=type, details=details, due_at=timezone.now() + timedelta(days=DSR_DAYS)
    )
    audit.record("privacy.request_create", actor=user, obj=dsr, request=request, details={"type": type})
    return dsr


def _check_handler(dpo, dsr: DataSubjectRequest) -> None:
    if dsr.user_id == dpo.pk:
        raise PermissionDenied("privacy.handle_own_request")  # separation of duties
    if dsr.status in (DataSubjectRequest.Status.COMPLETED, DataSubjectRequest.Status.REJECTED):
        raise ValidationError("This request is already closed.")


def start_request(*, dpo, dsr: DataSubjectRequest, request=None) -> None:
    _check_handler(dpo, dsr)
    dsr.status, dsr.handled_by = DataSubjectRequest.Status.IN_PROGRESS, dpo
    dsr.save(update_fields=["status", "handled_by", "updated_at"])
    audit.record("privacy.request_start", actor=dpo, obj=dsr, request=request)


@transaction.atomic
def complete_request(*, dpo, dsr: DataSubjectRequest, resolution: str, request=None) -> None:
    _check_handler(dpo, dsr)
    if not resolution.strip():
        raise ValidationError("Record what was done.")
    dsr.status, dsr.handled_by = DataSubjectRequest.Status.COMPLETED, dpo
    dsr.resolution, dsr.resolved_at = resolution, timezone.now()
    dsr.save(update_fields=["status", "handled_by", "resolution", "resolved_at", "updated_at"])
    audit.record("privacy.request_complete", actor=dpo, obj=dsr, request=request, details={"type": dsr.type})
    if dsr.type == DataSubjectRequest.Type.ACCESS:
        from .tasks import build_export

        transaction.on_commit(lambda: build_export.delay(str(dsr.pk)))
    elif dsr.type == DataSubjectRequest.Type.ERASE:
        anonymise(user=dsr.user, actor=dpo, request=request)


def reject_request(*, dpo, dsr: DataSubjectRequest, reason: str, request=None) -> None:
    _check_handler(dpo, dsr)
    if not reason.strip():
        raise ValidationError("A rejection must give the reason (the person can complain to the regulator).")
    dsr.status, dsr.handled_by = DataSubjectRequest.Status.REJECTED, dpo
    dsr.resolution, dsr.resolved_at = reason, timezone.now()
    dsr.save(update_fields=["status", "handled_by", "resolution", "resolved_at", "updated_at"])
    audit.record("privacy.request_reject", actor=dpo, obj=dsr, request=request, details={"type": dsr.type})


# --------------------------------------------------------------------------- access: the export
def export_dir() -> Path:
    path = Path(settings.SENTINEL_FILESTORE) / "exports"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def collect(user) -> dict:
    """Everything SentinelLMS holds about `user` (for an access request)."""
    from accounts.models import User
    from assessments.models import Grade, Submission
    from attendance.models import AdvisingLink, AttendanceRecord
    from audit.models import AuditLog
    from communication.models import ForumPost, ForumThread, Message
    from courses.models import Enrolment

    assert isinstance(user, User)
    ts = lambda d: d.isoformat() if d else None  # noqa: E731
    return {
        "generated_at": timezone.now().isoformat(),
        "profile": {
            "university_id": user.university_id,
            "name": user.name,
            "email": user.email,
            "national_id": user.national_id,
            "phone": user.phone,
            "account_created": ts(user.created_at),
            "last_login": ts(user.last_login),
            "two_step_verification": user.mfa_enabled,
        },
        "enrolments": [
            {"course": e.offering.course.code, "term": e.offering.term.code, "status": e.status}
            for e in Enrolment.objects.filter(student=user).select_related(
                "offering__course", "offering__term"
            )
        ],
        "grades": [
            {
                "assessment": (g.assignment or g.quiz).title,
                "course": (g.assignment or g.quiz).offering.course.code,
                "score": str(g.score),
                "status": g.status,
                "released_at": ts(g.released_at),
            }
            for g in Grade.objects.filter(student=user, status__in=["released", "locked"]).select_related(
                "assignment__offering__course", "quiz__offering__course"
            )
        ],
        "submissions": [
            {
                "assignment": s.assignment.title,
                "submitted_at": ts(s.submitted_at),
                "late": s.is_late,
                "file": s.file.original_name,
                "sha256": s.sha256,
                "superseded": s.deleted_at is not None,
            }
            for s in Submission.all_objects.filter(student=user).select_related("assignment", "file")
        ],
        "attendance": [
            {"course": r.offering.course.code, "date": r.session_date.isoformat(), "status": r.status}
            for r in AttendanceRecord.objects.filter(student=user).select_related("offering__course")
        ],
        "advising_notes_about_me": [
            {"advisor": link.advisor.name, "notes": link.notes, "active": link.is_active}
            for link in AdvisingLink.objects.filter(student=user).select_related("advisor")
        ],
        "messages": [
            {
                "from": m.sender.name,
                "to": m.recipient.name,
                "subject": m.subject,
                "body": m.body,
                "sent_at": ts(m.created_at),
            }
            for m in Message.objects.filter(sender=user).select_related("sender", "recipient")
            | Message.objects.filter(recipient=user).select_related("sender", "recipient")
        ],
        "forum": [
            {"thread": t.title, "body": t.body, "at": ts(t.created_at)}
            for t in ForumThread.objects.filter(author=user)
        ]
        + [
            {"thread": p.thread.title, "body": p.body, "at": ts(p.created_at)}
            for p in ForumPost.objects.filter(author=user).select_related("thread")
        ],
        "consents": [
            {
                "purpose": c.purpose,
                "notice_version": c.policy_version,
                "given_at": ts(c.given_at),
                "withdrawn_at": ts(c.withdrawn_at),
            }
            for c in Consent.objects.filter(user=user)
        ],
        "my_activity_log": [
            {"at": ts(a.occurred_at), "action": a.action, "ip": a.ip_address, "outcome": a.outcome}
            for a in AuditLog.objects.filter(actor_id=user.pk).order_by("-id")[:500]
        ],
    }


def write_export(dsr: DataSubjectRequest) -> str:
    """Build the ZIP (data.json + the person's submission files) with an unguessable name, owner
    read/write only, then record it on the request. Returns the file name."""
    from assessments.models import Submission
    from content import uploads

    user = dsr.user
    name = f"{secrets.token_urlsafe(24)}.zip"
    final = export_dir() / name
    tmp = final.with_suffix(".part")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.json", json.dumps(collect(user), indent=2, ensure_ascii=False))
        zf.writestr(
            "README.txt",
            "Your SentinelLMS data, prepared for your access request.\n"
            "data.json holds your records; submissions/ holds the files you submitted.\n",
        )
        for s in Submission.all_objects.filter(student=user).select_related("file"):
            path = uploads.clean_path(s.file)
            if path.exists():
                zf.write(path, f"submissions/{s.pk}-{uploads.safe_display_name(s.file.original_name)}")
    os.replace(tmp, final)
    dsr.export_name, dsr.export_expires_at = name, timezone.now() + timedelta(days=EXPORT_DAYS)
    dsr.save(update_fields=["export_name", "export_expires_at", "updated_at"])
    audit.record(
        "privacy.export_ready", actor=None, obj=dsr, details={"expires": dsr.export_expires_at.isoformat()}
    )
    return name


def export_path(dsr: DataSubjectRequest) -> Path | None:
    if not dsr.export_name or dsr.export_expires_at is None or dsr.export_expires_at <= timezone.now():
        return None
    path = export_dir() / dsr.export_name
    return path if path.exists() else None


def remove_export(dsr: DataSubjectRequest) -> None:
    if dsr.export_name:
        (export_dir() / dsr.export_name).unlink(missing_ok=True)
    dsr.export_name, dsr.export_expires_at = "", None
    dsr.save(update_fields=["export_name", "export_expires_at", "updated_at"])


# --------------------------------------------------------------------------- erasure
ERASED_NAME = "Former user"
ERASED_MESSAGE = "[Removed: the sender's data was erased at their request.]"


@transaction.atomic
def anonymise(*, user, actor, request=None) -> None:
    """Right to erasure where the law allows it. Identifying data is removed and the account can
    never sign in again; academic records the university must keep (grades, grade changes,
    attendance) stay, but now point at an anonymous account. The audit log is kept as well
    (Egypt Law 175/2018 requires log retention), so the old university ID is recorded once."""
    from accounts.models import MFADevice, RecoveryCode
    from accounts.services import force_logout
    from communication.models import Message

    old_id = user.university_id
    tag = user.pk.hex[:12]
    force_logout(user, by=actor, reason="erasure", request=request)
    MFADevice.objects.filter(user=user).delete()
    RecoveryCode.objects.filter(user=user).delete()
    Message.objects.filter(sender=user).update(
        subject="[removed]", body=ERASED_MESSAGE, updated_at=timezone.now()
    )
    user.university_id = f"ERASED-{tag}"
    user.email = f"erased-{tag}@invalid.example"
    user.name = ERASED_NAME
    user.national_id = ""
    user.phone = ""
    user.mfa_enabled = False
    user.is_active = False
    user.set_unusable_password()
    user.save()
    audit.record(
        "privacy.erase", actor=actor, obj=user, request=request, details={"former_university_id": old_id}
    )


# --------------------------------------------------------------------------- breach register
def record_breach(*, actor, request=None, **fields) -> PersonalDataBreach:
    breach = PersonalDataBreach.objects.create(reported_by=actor, **fields)
    audit.record(
        "privacy.breach_record",
        actor=actor,
        obj=breach,
        request=request,
        details={"risk": breach.risk, "people_affected": breach.people_affected},
    )
    from accounts.services import alert

    deadline = breach.deadline.strftime("%d %b %Y %H:%M UTC")
    for person in privacy_contacts():
        if person.pk != actor.pk:
            alert(person, "breach_recorded", title=breach.title, deadline=deadline)
    return breach


def update_breach(*, actor, breach: PersonalDataBreach, request=None, **fields) -> None:
    changed = sorted(k for k, v in fields.items() if getattr(breach, k) != v)
    for k, v in fields.items():
        setattr(breach, k, v)
    breach.save()
    audit.record(
        "privacy.breach_update", actor=actor, obj=breach, request=request, details={"changed": changed}
    )


def breaches_needing_alert():
    """Breaches that must be notified, still are not, and have 24 hours or less left."""
    soon = timezone.now() + timedelta(hours=24)
    return [
        b
        for b in PersonalDataBreach.objects.filter(
            authority_notified_at__isnull=True, closed_at__isnull=True, deadline_alert_sent=False
        ).exclude(risk=PersonalDataBreach.Risk.UNLIKELY)
        if b.deadline <= soon
    ]


def privacy_contacts():
    """Active accounts holding the DPO or Security Officer role (who receive breach alerts)."""
    from rbac.models import UserRole

    ids = UserRole.objects.filter(role__code__in=["dpo", "security_officer"], revoked_at__isnull=True).values(
        "user_id"
    )
    return get_user_model().objects.filter(pk__in=ids, is_active=True)
