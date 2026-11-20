"""Identity pages (proposal 5.2 and 7): login, MFA, recovery codes, password reset/change,
account security (sessions) and the privacy-notice consent of the first login."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, logout
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

from audit import services as audit
from audit.models import AuditLog, SecurityEvent
from core.net import client_ip
from privacy.models import Consent

from . import mfa, services, sessions, throttle
from .forms import AsyncPasswordResetForm, CodeForm, ConsentForm, LoginForm, RecoveryCodeForm

GENERIC_LOGIN_ERROR = "Invalid university ID or password."
GENERIC_CODE_ERROR = "That code is not valid. Check your authenticator app and try again."
THROTTLED_ERROR = "Too many wrong codes. Wait a little before trying again."


def _when(value: str):
    """ISO timestamp text -> aware datetime (None if empty or malformed)."""
    from datetime import datetime

    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def lockout(request, original_response=None, credentials=None) -> HttpResponse:
    """Shown for ANY username after 5 failures, so it reveals nothing about which IDs exist."""
    minutes = int(float(settings.AXES_COOLOFF_TIME) * 60)
    return render(request, "accounts/lockout.html", {"minutes": minutes}, status=429)


# --------------------------------------------------------------------------- login
@never_cache
@sensitive_post_parameters("password")
@require_http_methods(["GET", "POST"])
def login_view(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)
    form = LoginForm(request.POST or None)
    if request.method == "POST":
        ip = client_ip(request)
        if throttle.ip_blocked(ip):
            services.security_event(SecurityEvent.Type.LOCKOUT, request, severity="warning", scope="ip")
            return lockout(request)
        if form.is_valid():
            user = authenticate(
                request, username=form.cleaned_data["username"], password=form.cleaned_data["password"]
            )
            if getattr(request, "axes_locked_out", False):
                return lockout(request)
            if user is None:
                throttle.record_failure(ip)
                form.add_error(None, GENERIC_LOGIN_ERROR)
            elif services.is_locked(user):  # locked by the helpdesk or a lockout still running
                return lockout(request)
            elif mfa.confirmed_device(user) is not None:
                services.begin_mfa(request, user)
                return redirect("accounts:mfa_verify")
            else:
                # First login (or MFA reset): signed in, but the setup gate allows nothing
                # except enrolling MFA and accepting the privacy notice.
                services.finish_login(request, user, user.backend, mfa_verified=False, method="password")
                return redirect("accounts:mfa_setup")
    return render(request, "accounts/login.html", {"form": form})


@never_cache
@require_http_methods(["GET", "POST"])
def mfa_verify(request: HttpRequest) -> HttpResponse:
    user, backend = services.pending_user(request)
    if user is None:
        messages.info(request, "Please sign in again.")
        return redirect("accounts:login")
    device = mfa.confirmed_device(user)
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ok, reason = mfa.verify_totp(device, form.cleaned_data["code"])
        if ok:
            services.finish_login(request, user, backend, mfa_verified=True, method="totp")
            return redirect(settings.LOGIN_REDIRECT_URL)  # fixed target: no open redirect via ?next=
        services.security_event(SecurityEvent.Type.MFA_FAILED, request, user=user, reason=reason)
        audit.record(
            "auth.mfa",
            outcome=AuditLog.Outcome.DENIED,
            actor=user,
            request=request,
            details={"reason": reason},
        )
        form.add_error(None, THROTTLED_ERROR if reason == "throttled" else GENERIC_CODE_ERROR)
    return render(request, "accounts/mfa_verify.html", {"form": form})


@never_cache
@require_http_methods(["GET", "POST"])
def mfa_recovery(request: HttpRequest) -> HttpResponse:
    user, backend = services.pending_user(request)
    if user is None:
        return redirect("accounts:login")
    device = mfa.confirmed_device(user)
    form = RecoveryCodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        allowed, _ = device.verify_is_allowed()
        if allowed and mfa.use_recovery_code(user, form.cleaned_data["code"]):
            device.throttle_reset()
            services.finish_login(request, user, backend, mfa_verified=True, method="recovery_code")
            left = mfa.remaining_recovery_codes(user)
            services.alert(user, "recovery_code_used", request, remaining=left)
            messages.warning(request, f"You signed in with a recovery code. {left} code(s) left.")
            return redirect("accounts:security")
        if allowed:
            device.throttle_increment()
        services.security_event(SecurityEvent.Type.MFA_FAILED, request, user=user, reason="recovery_code")
        form.add_error(None, GENERIC_CODE_ERROR if allowed else THROTTLED_ERROR)
    return render(request, "accounts/mfa_recovery.html", {"form": form})


@require_POST
def logout_view(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        audit.record("auth.logout", actor=request.user, request=request)
        sessions.remove(request.user.pk, request.session.session_key)
    logout(request)
    messages.info(request, "You have signed out.")
    return redirect("accounts:login")


# --------------------------------------------------------------------------- MFA enrolment
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def mfa_setup(request: HttpRequest) -> HttpResponse:
    user = request.user
    if request.session.get("mfa_verified"):
        return redirect("accounts:security")
    device = mfa.pending_device(user)
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ok, reason = mfa.verify_totp(device, form.cleaned_data["code"])
        if ok:
            mfa.confirm_device(device)
            codes = mfa.generate_recovery_codes(user)
            request.session["mfa_verified"] = True
            sessions.remove(user.pk, request.session.session_key)
            request.session.cycle_key()  # privilege change: new session ID
            sessions.register(request, user)
            services.alert(user, "mfa_enabled", request)
            audit.record("auth.mfa_enrol", actor=user, obj=user, request=request)
            return render(request, "accounts/recovery_codes.html", {"codes": codes, "first_time": True})
        form.add_error(None, THROTTLED_ERROR if reason == "throttled" else GENERIC_CODE_ERROR)
    uri = mfa.provisioning_uri(user, device.secret)
    context = {"form": form, "qr": mfa.qr_data_uri(uri), "secret": device.secret}
    return render(request, "accounts/mfa_setup.html", context)


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def recovery_codes(request: HttpRequest) -> HttpResponse:
    """Replace the recovery codes; needs a current authenticator code (re-authentication)."""
    device = mfa.confirmed_device(request.user)
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ok, reason = mfa.verify_totp(device, form.cleaned_data["code"])
        if ok:
            codes = mfa.generate_recovery_codes(request.user)
            services.alert(request.user, "recovery_codes_regenerated", request)
            audit.record("auth.recovery_codes_regenerated", actor=request.user, request=request)
            return render(request, "accounts/recovery_codes.html", {"codes": codes, "first_time": False})
        form.add_error(None, THROTTLED_ERROR if reason == "throttled" else GENERIC_CODE_ERROR)
    return render(
        request,
        "accounts/recovery_codes_confirm.html",
        {"form": form, "remaining": mfa.remaining_recovery_codes(request.user)},
    )


# --------------------------------------------------------------------------- privacy notice (first login)
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def privacy_consent(request: HttpRequest) -> HttpResponse:
    form = ConsentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        Consent.objects.get_or_create(
            user=request.user,
            policy_version=settings.PRIVACY_NOTICE_VERSION,
            purpose="core_lms",
            withdrawn_at=None,
            defaults={"given_at": timezone.now()},
        )
        request.session["consent_ok"] = settings.PRIVACY_NOTICE_VERSION
        audit.record(
            "privacy.consent_given",
            actor=request.user,
            request=request,
            details={"policy_version": settings.PRIVACY_NOTICE_VERSION, "purpose": "core_lms"},
        )
        return redirect(settings.LOGIN_REDIRECT_URL)
    return render(
        request, "accounts/privacy_consent.html", {"form": form, "version": settings.PRIVACY_NOTICE_VERSION}
    )


# --------------------------------------------------------------------------- account security page
@never_cache
@login_required
@require_http_methods(["GET"])
def security(request: HttpRequest) -> HttpResponse:
    rows = sessions.active(request.user, request.session.session_key)
    for row in rows:  # stored as ISO text in Redis; datetimes so the template can format them
        row["created"], row["last_seen"] = _when(row["created"]), _when(row["last_seen"])
    context = {
        "previous_login": _when(request.session.get("previous_login", "")),
        "sessions": rows,
        "mfa_enabled": request.user.mfa_enabled,
        "recovery_left": mfa.remaining_recovery_codes(request.user),
        "idle_limit": request.session.get("idle_limit"),
    }
    return render(request, "accounts/security.html", context)


@login_required
@require_POST
def end_other_sessions(request: HttpRequest) -> HttpResponse:
    ended = sessions.end_sessions(request.user, keep_key=request.session.session_key)
    audit.record("auth.sessions_ended", actor=request.user, request=request, details={"count": ended})
    if ended:
        services.alert(request.user, "sessions_ended", request, count=ended)
    messages.success(request, f"Signed out {ended} other session(s).")
    return redirect("accounts:security")


# --------------------------------------------------------------------------- passwords
@method_decorator(never_cache, name="dispatch")
class PasswordResetView(auth_views.PasswordResetView):
    form_class = AsyncPasswordResetForm
    template_name = "accounts/password_reset.html"
    email_template_name = "accounts/email/password_reset.txt"
    subject_template_name = "accounts/email/password_reset_subject.txt"
    success_url = reverse_lazy("accounts:password_reset_done")

    def form_valid(self, form):
        audit.record("auth.password_reset_requested", request=self.request)
        return super().form_valid(form)


class PasswordResetDoneView(auth_views.PasswordResetDoneView):
    template_name = "accounts/password_reset_done.html"


@method_decorator(never_cache, name="dispatch")
class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    """Also used by invitations (first password). The token is single-use (it is bound to the
    password hash and last login) and expires after PASSWORD_RESET_TIMEOUT (30 minutes)."""

    template_name = "accounts/password_reset_confirm.html"
    success_url = reverse_lazy("accounts:password_reset_complete")
    post_reset_login = False

    def form_valid(self, form):
        response = super().form_valid(form)
        services.after_password_change(self.request, form.user, keep_current=False, how="reset")
        return response


class PasswordResetCompleteView(auth_views.PasswordResetCompleteView):
    template_name = "accounts/password_reset_complete.html"


@method_decorator(never_cache, name="dispatch")
class PasswordChangeView(auth_views.PasswordChangeView):
    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("accounts:security")

    def form_valid(self, form):
        sessions.remove(form.user.pk, self.request.session.session_key)  # its ID is about to change
        response = super().form_valid(form)  # keeps THIS session valid (update_session_auth_hash)
        ended = services.after_password_change(self.request, form.user, keep_current=True, how="change")
        sessions.register(self.request, form.user)
        messages.success(self.request, f"Password changed. {ended} other session(s) signed out.")
        return response
