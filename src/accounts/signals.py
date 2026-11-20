"""Record failed logins and lockouts (proposal 5.7: logins and failures, lockouts).

django-axes keeps the live counters in Redis; these handlers write the durable evidence
(security_events + audit_log) and mirror the state into users.failed_logins / locked_until so
the helpdesk and reports can see it. The password is never logged: Django masks it in
`credentials` and we only read the username.
"""

from __future__ import annotations

from axes.signals import user_locked_out
from django.conf import settings
from django.contrib.auth.signals import user_login_failed
from django.db.models import F
from django.dispatch import receiver

from audit import services as audit
from audit.models import AuditLog, SecurityEvent

from .models import User
from .services import lock_for, security_event


@receiver(user_login_failed, dispatch_uid="sentinel-login-failed")
def on_login_failed(sender, credentials, request=None, **kwargs):
    username = str(credentials.get("username", ""))[:150]
    security_event(SecurityEvent.Type.LOGIN_FAILED, request, username=username, severity="info")
    User.objects.filter(university_id=username).update(failed_logins=F("failed_logins") + 1)
    audit.record(
        "auth.login", outcome=AuditLog.Outcome.DENIED, request=request, details={"university_id": username}
    )


@receiver(user_locked_out, dispatch_uid="sentinel-locked-out")
def on_locked_out(sender, request=None, username=None, ip_address=None, **kwargs):
    username = str(username or "")[:150]
    minutes = float(settings.AXES_COOLOFF_TIME) * 60
    User.objects.filter(university_id=username).update(locked_until=lock_for(minutes))
    security_event(SecurityEvent.Type.LOCKOUT, request, username=username, severity="warning")
    audit.record(
        "auth.lockout",
        outcome=AuditLog.Outcome.DENIED,
        request=request,
        details={"university_id": username, "minutes": minutes},
    )
