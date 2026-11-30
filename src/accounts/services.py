"""Identity workflows shared by the views, signals and (from Phase 3) the helpdesk."""

from __future__ import annotations

import logging
import time
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.tokens import default_token_generator
from django.db import transaction
from django.db.models import Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from audit import services as audit
from audit.models import SecurityEvent
from core.net import client_ip

from . import devices, sessions
from .models import MFADevice, RecoveryCode, User
from .tasks import send_plain_email, send_security_alert

PENDING = "sentinel_mfa_pending"


# --------------------------------------------------------------------------- notifications
def alert(user: User, kind: str, request=None, **context) -> None:
    """Queue a security e-mail after the current transaction commits (never for a rolled-back
    change). Contains no secrets: no codes, tokens or passwords."""
    ctx = {
        "when": timezone.now().strftime("%d %b %Y %H:%M UTC"),
        "ip": client_ip(request) if request is not None else "",
        **context,
    }
    transaction.on_commit(lambda: send_security_alert.delay(user.email, user.name, kind, ctx), robust=True)


_security_log = logging.getLogger("sentinel.security")
_LEVELS = {"info": logging.INFO, "warning": logging.WARNING, "critical": logging.CRITICAL}


def _privileged(user) -> bool:
    from rbac import catalogue
    from rbac.models import UserRole

    codes = [r.code for r in catalogue.ROLES if r.privileged]
    return UserRole.objects.filter(user=user, role__code__in=codes, revoked_at__isnull=True).exists()


def security_event(event_type, request=None, user=None, username="", severity="warning", **details):
    # Phase 11: every security event is also one structured log line for Loki/Grafana alerts.
    # The attempted username is never logged (people type passwords into that box); users are
    # identified by their random UUID, not by name.
    _security_log.log(
        _LEVELS.get(severity, logging.WARNING),
        "security_event",
        extra={
            "event_type": str(event_type),
            "severity": severity,
            "ip": client_ip(request) if request is not None else None,
            "user_id": str(user.pk) if user is not None else None,
            "privileged": bool(
                user is not None and event_type == SecurityEvent.Type.NEW_DEVICE and _privileged(user)
            ),
            **{f"d_{k}": v for k, v in details.items() if isinstance(v, (str, int, float, bool))},
        },
    )
    return SecurityEvent.objects.create(
        event_type=event_type,
        severity=severity,
        user=user,
        username_attempted=(username or "")[:150],
        ip_address=client_ip(request) if request is not None else None,
        user_agent=(request.META.get("HTTP_USER_AGENT", "")[:500] if request is not None else ""),
        details=details or None,
    )


# --------------------------------------------------------------------------- login
def idle_minutes(user: User) -> int:
    """Shortest idle timeout of the user's active roles (staff 30), otherwise 60 (students)."""
    from rbac.models import Role

    now = timezone.now()
    limits = Role.objects.filter(
        user_roles__user=user,
        user_roles__revoked_at__isnull=True,
    ).filter(Q(user_roles__expires_at__isnull=True) | Q(user_roles__expires_at__gt=now))
    values = list(limits.values_list("session_idle_minutes", flat=True))
    return min(values) if values else settings.SENTINEL_IDLE_MINUTES_DEFAULT


def is_locked(user: User) -> bool:
    return bool(user.locked_until and user.locked_until > timezone.now())


def begin_mfa(request, user: User) -> None:
    """Password accepted: remember who is mid-login, but do NOT log them in yet."""
    request.session.cycle_key()
    request.session[PENDING] = {"uid": str(user.pk), "backend": user.backend, "at": time.time()}


def pending_user(request) -> tuple[User | None, str]:
    data = request.session.get(PENDING)
    if not data or time.time() - data.get("at", 0) > settings.SENTINEL_MFA_PENDING_SECONDS:
        request.session.pop(PENDING, None)
        return None, ""
    user = User.objects.filter(pk=data["uid"], is_active=True).first()
    return user, data["backend"]


def finish_login(request, user: User, backend: str, *, mfa_verified: bool, method: str) -> None:
    previous = user.last_login
    request.session.pop(PENDING, None)
    login(request, user, backend=backend)  # rotates the session ID (session fixation defence)
    session = request.session
    session["mfa_verified"] = mfa_verified
    session["idle_limit"] = idle_minutes(user)
    session["last_activity"] = time.time()
    session["previous_login"] = previous.isoformat() if previous else ""
    User.objects.filter(pk=user.pk).update(failed_logins=0, locked_until=None)
    sessions.register(request, user)
    if devices.check_and_remember(request, user):
        security_event(SecurityEvent.Type.NEW_DEVICE, request, user=user, severity="info")
        alert(
            user,
            "new_device",
            request,
            device=sessions._describe_agent(request.META.get("HTTP_USER_AGENT", "")),
        )
    audit.record("auth.login", actor=user, request=request, details={"method": method, "mfa": mfa_verified})


# --------------------------------------------------------------------------- passwords
def after_password_change(request, user: User, *, keep_current: bool, how: str) -> int:
    """Shared clean-up after a password change or reset: end other sessions, clear any
    lockout, alert the user, write the audit entry."""
    from axes.utils import reset as axes_reset

    keep = request.session.session_key if keep_current else None
    ended = sessions.end_sessions(user, keep_key=keep)
    axes_reset(username=user.university_id)
    User.objects.filter(pk=user.pk).update(failed_logins=0, locked_until=None)
    alert(user, "password_changed", request, how=how, ended=ended)
    audit.record(
        "auth.password_" + how, actor=user, obj=user, request=request, details={"sessions_ended": ended}
    )
    return ended


def password_link(user: User, base_url: str | None = None) -> str:
    base = (base_url or settings.SENTINEL_PUBLIC_URL).rstrip("/")
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    return base + reverse("accounts:password_reset_confirm", kwargs={"uidb64": uid, "token": token})


def send_invitation(user: User, *, invited_by=None, base_url: str | None = None) -> None:
    """First login (proposal 7): the account starts with an unusable password; the user sets
    one through a single-use 30-minute link, then enrols MFA and accepts the privacy notice."""
    if user.has_usable_password():
        raise ValueError("user already has a password; use the password-reset flow")
    link = password_link(user, base_url)
    body = render_to_string(
        "accounts/email/invitation.txt",
        {"name": user.name, "link": link, "minutes": settings.PASSWORD_RESET_TIMEOUT // 60},
    )
    transaction.on_commit(
        lambda: send_plain_email.delay(user.email, "Activate your SentinelLMS account", body), robust=True
    )
    audit.record("account.invite", actor=invited_by, obj=user)


# ------------------------------------------------- helpdesk actions (wired to roles in Phase 3)
def unlock_account(user: User, *, by=None, request=None) -> None:
    from axes.utils import reset as axes_reset

    axes_reset(username=user.university_id)
    User.objects.filter(pk=user.pk).update(failed_logins=0, locked_until=None)
    audit.record("account.unlock", actor=by, obj=user, request=request)


def reset_mfa(user: User, *, by=None, reason: str, request=None) -> None:
    """After an identity check (proposal 2): remove the authenticator and recovery codes and
    end all sessions; the user must enrol again at next login."""
    with transaction.atomic():
        MFADevice.objects.filter(user=user).delete()
        RecoveryCode.objects.filter(user=user).delete()
        User.objects.filter(pk=user.pk).update(mfa_enabled=False)
    sessions.end_sessions(user)
    alert(user, "mfa_enabled", request, reset=True)
    audit.record("account.mfa_reset", actor=by, obj=user, request=request, details={"reason": reason})


def lock_for(minutes: float) -> timezone.datetime:
    return timezone.now() + timedelta(minutes=minutes)


def lock_account(user: User, *, by=None, reason: str, request=None) -> None:
    """Security Officer: lock an account until the helpdesk unlocks it, and end its sessions."""
    User.objects.filter(pk=user.pk).update(locked_until=timezone.now() + timedelta(days=36500))
    ended = sessions.end_sessions(user)
    security_event(
        SecurityEvent.Type.LOCKOUT, request, user=user, severity="warning", manual=True, reason=reason
    )
    audit.record(
        "account.lock",
        actor=by,
        obj=user,
        request=request,
        details={"reason": reason, "sessions_ended": ended},
    )


def force_logout(user: User, *, by=None, reason: str, request=None) -> int:
    ended = sessions.end_sessions(user)
    audit.record(
        "account.force_logout",
        actor=by,
        obj=user,
        request=request,
        details={"reason": reason, "sessions_ended": ended},
    )
    return ended
