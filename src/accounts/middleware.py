"""Session and first-login enforcement (proposal 5.1 and 7)."""

from __future__ import annotations

import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.urls import Resolver404, resolve

from audit import services as audit

from . import devices, mfa, sessions

# Pages that never need a finished account setup (public pages and the setup steps themselves).
_PUBLIC = {"core:healthz", "core:security_txt", "core:security_report", "accounts:logout"}


def _url_name(request) -> str | None:
    try:
        match = resolve(request.path_info)
    except Resolver404:
        return None
    return f"{match.namespace}:{match.url_name}" if match.namespace else match.url_name


class IdleTimeoutMiddleware:
    """Signs the user out after N idle minutes: 30 for staff roles, 60 for students
    (roles.session_idle_minutes). Redis also expires the session after SESSION_COOKIE_AGE."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            session = request.session
            now = time.time()
            limit = session.get("idle_limit", settings.SENTINEL_IDLE_MINUTES_DEFAULT) * 60
            last = session.get("last_activity", now)
            if now - last > limit:
                audit.record("auth.idle_timeout", actor=request.user, request=request)
                sessions.remove(request.user.pk, session.session_key)
                logout(request)
                messages.info(request, "You were signed out after a period of inactivity.")
                return redirect("accounts:login")
            session["last_activity"] = now
        return self.get_response(request)


class AccountSetupMiddleware:
    """First-login gate: until the user has enrolled MFA in THIS session and accepted the
    current privacy notice, every page except the next setup step redirects there."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            step = self._next_step(request)
            if step == "logout":
                # Password-only session for an account that has MFA (e.g. enrolled elsewhere
                # meanwhile): never let it continue or re-enrol.
                logout(request)
                return redirect("accounts:login")
            if step and _url_name(request) not in _PUBLIC | {step}:
                return redirect(step)
        return self.get_response(request)

    @staticmethod
    def _next_step(request) -> str | None:
        session = request.session
        if not session.get("mfa_verified"):
            return "logout" if mfa.confirmed_device(request.user) else "accounts:mfa_setup"
        if session.get("consent_ok") != settings.PRIVACY_NOTICE_VERSION:
            from privacy.models import Consent

            if Consent.objects.filter(
                user=request.user, policy_version=settings.PRIVACY_NOTICE_VERSION, withdrawn_at__isnull=True
            ).exists():
                session["consent_ok"] = settings.PRIVACY_NOTICE_VERSION
            else:
                return "accounts:privacy_consent"
        return None


class SessionTrackingMiddleware:
    """Keeps the per-user session index fresh and sets the new-device cookie."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and request.session.session_key:
            sessions.touch(request)
        token = getattr(request, "_sentinel_device_cookie", None)
        if token:
            devices.set_cookie(response, token)
        return response
