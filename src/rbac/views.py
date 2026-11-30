"""Role management and staff consoles (proposal Section 2). Every view checks permissions on
the server; a refused request is logged as a security event and returns the generic 403 page."""

from __future__ import annotations

from datetime import datetime, time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from accounts import services as account_services
from accounts.forms import AsyncPasswordResetForm
from accounts.models import User
from audit import services as audit
from audit.models import AuditLog, SecurityEvent
from privacy.models import Consent

from . import access, catalogue, services
from .forms import (
    AwarenessForm,
    GrantForm,
    HelpdeskActionForm,
    LookupForm,
    ReasonForm,
    SecurityActionForm,
)
from .models import UserRole

ASSIGN_PERMS = (
    "role.view",
    "role.assign_staff",
    "role.appoint_hod",
    "role.assign_dept_staff",
    "role.assign_student",
)


def _deny(request, perm):
    raise PermissionDenied(perm)  # logged by rbac.middleware.DenialLoggingMiddleware


# --------------------------------------------------------------------------- my roles
@never_cache
@login_required
@require_GET
def my_roles(request):
    active = {(g.role, g.scope_type, str(g.scope_id)) for g in access.active_grants(request.user)}
    rows = []
    for grant in UserRole.objects.filter(user=request.user, revoked_at__isnull=True).select_related("role"):
        is_active = (grant.role.code, grant.scope_type, str(grant.scope_id)) in active
        if is_active:
            status = "Active"
        elif grant.expires_at and grant.expires_at <= timezone.now():
            status = "Expired"
        elif not request.user.mfa_enabled:
            status = "Inactive: two-step verification required"
        else:
            status = "Inactive: read the security-awareness page first"
        rows.append({"grant": grant, "status": status, "active": is_active})
    return render(request, "rbac/my_roles.html", {"rows": rows})


# --------------------------------------------------------------------------- role management
@never_cache
@login_required
@require_GET
def roles(request):
    if not any(access.has_any(request.user, p) for p in ASSIGN_PERMS):
        _deny(request, "role.view")
    if access.has_perm(request.user, "role.view", access.INSTITUTION):
        grants = UserRole.objects.filter(revoked_at__isnull=True)
    else:
        grants = UserRole.objects.filter(revoked_at__isnull=True, granted_by=request.user)
    grants = grants.select_related("user", "role", "granted_by").order_by("-created_at")[:200]
    return render(
        request, "rbac/roles.html", {"form": GrantForm(), "grants": grants, "revoke_form": ReasonForm()}
    )


@login_required
@require_POST
def grant(request):
    form = GrantForm(request.POST)
    if form.is_valid():
        data = form.cleaned_data
        expires = None
        if data.get("expires_at"):
            expires = timezone.make_aware(datetime.combine(data["expires_at"], time(23, 59)))
        try:
            services.grant_role(
                actor=request.user,
                user=data["user"],
                role_code=data["role"],
                scope=data["scope"],
                reason=data["reason"],
                expires_at=expires,
                request=request,
            )
        except ValidationError as exc:
            form.add_error(None, exc)
        else:
            messages.success(
                request,
                f"{catalogue.ROLE_BY_CODE[data['role']].name} granted to {data['user'].university_id}.",
            )
            return redirect("rbac:roles")
    if not any(access.has_any(request.user, p) for p in ASSIGN_PERMS):
        _deny(request, "role.view")
    grants = UserRole.objects.filter(revoked_at__isnull=True, granted_by=request.user).select_related(
        "user", "role"
    )
    return render(
        request,
        "rbac/roles.html",
        {"form": form, "grants": grants[:200], "revoke_form": ReasonForm()},
        status=400,
    )


@login_required
@require_POST
def revoke(request, pk):
    grant_obj = get_object_or_404(
        UserRole.objects.select_related("role", "user"), pk=pk, revoked_at__isnull=True
    )
    form = ReasonForm(request.POST)
    if not form.is_valid():
        messages.error(request, "A reason is required to revoke a role.")
        return redirect("rbac:roles")
    services.revoke_role(
        actor=request.user, grant=grant_obj, reason=form.cleaned_data["reason"], request=request
    )
    messages.success(request, f"{grant_obj.role.name} revoked from {grant_obj.user.university_id}.")
    return redirect("rbac:roles")


# --------------------------------------------------------------------------- helpdesk console
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def helpdesk(request):
    if not access.has_perm(request.user, "account.unlock", access.INSTITUTION):
        _deny(request, "account.unlock")
    target, action_form = None, None
    lookup = LookupForm(request.GET or None)
    if request.method == "POST":
        action_form = HelpdeskActionForm(request.POST)
        if action_form.is_valid():
            data = action_form.cleaned_data
            target = User.objects.filter(university_id=data["university_id"]).first()
            if target is None:
                raise PermissionDenied("unknown account")
            if target.pk == request.user.pk:
                raise PermissionDenied("Helpdesk staff cannot act on their own account.")
            _helpdesk_action(request, target, data["action"], data["reason"])
            # Fixed URL name + encoded query: the redirect target never comes from the request.
            query = urlencode({"university_id": target.university_id})
            return redirect(reverse("rbac:helpdesk") + "?" + query)
        target = User.objects.filter(university_id=request.POST.get("university_id", "")).first()
    elif lookup.is_valid():
        target = User.objects.filter(university_id=lookup.cleaned_data["university_id"].strip()).first()
        if target is None:
            messages.error(request, "No account with that university ID.")
        else:
            audit.record("account.lookup", actor=request.user, obj=target, request=request)
    if target is not None and action_form is None:
        action_form = HelpdeskActionForm(initial={"university_id": target.university_id})
    context = {
        "lookup": lookup,
        "target": target,
        "action_form": action_form,
        "locked": target is not None and account_services.is_locked(target),
    }
    return render(request, "rbac/helpdesk.html", context)


def _helpdesk_action(request, target, action, reason):
    perm = {"unlock": "account.unlock", "send_reset": "account.send_reset", "reset_mfa": "account.reset_mfa"}[
        action
    ]
    if not access.has_perm(request.user, perm, access.INSTITUTION):
        _deny(request, perm)
    if action == "unlock":
        account_services.unlock_account(target, by=request.user, request=request)
        messages.success(request, f"{target.university_id} unlocked.")
    elif action == "reset_mfa":
        account_services.reset_mfa(target, by=request.user, reason=reason, request=request)
        messages.success(
            request, f"Two-step verification reset for {target.university_id}; all sessions ended."
        )
    else:
        if target.has_usable_password():
            form = AsyncPasswordResetForm(data={"email": target.email})
            form.is_valid()
            form.save(
                request=request,
                use_https=True,
                subject_template_name="accounts/email/password_reset_subject.txt",
                email_template_name="accounts/email/password_reset.txt",
            )
        else:
            account_services.send_invitation(
                target, invited_by=request.user, base_url=request.build_absolute_uri("/")
            )
        audit.record(
            "account.send_reset", actor=request.user, obj=target, request=request, details={"reason": reason}
        )
        messages.success(request, f"A link was e-mailed to {target.university_id}.")


# --------------------------------------------------------------------------- security officer console
@never_cache
@login_required
@require_GET
def security_console(request):
    if not access.has_perm(request.user, "security_event.read", access.INSTITUTION):
        _deny(request, "security_event.read")
    events = SecurityEvent.objects.select_related("user").order_by("-occurred_at")[:100]
    log = (
        AuditLog.objects.order_by("-id")[:100]
        if access.has_perm(request.user, "audit.read", access.INSTITUTION)
        else []
    )
    return render(request, "rbac/security.html", {"events": events, "log": log, "form": SecurityActionForm()})


@login_required
@require_POST
def security_action(request):
    form = SecurityActionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Fill in the university ID, action and reason.")
        return redirect("rbac:security")
    data = form.cleaned_data
    perm = {"lock": "account.lock", "force_logout": "account.force_logout"}[data["action"]]
    if not access.has_perm(request.user, perm, access.INSTITUTION):
        _deny(request, perm)
    target = User.objects.filter(university_id=data["university_id"].strip()).first()
    if target is None or target.pk == request.user.pk:
        messages.error(request, "No such account (or it is your own).")
        return redirect("rbac:security")
    if data["action"] == "lock":
        account_services.lock_account(target, by=request.user, reason=data["reason"], request=request)
        messages.success(request, f"{target.university_id} locked and signed out.")
    else:
        n = account_services.force_logout(target, by=request.user, reason=data["reason"], request=request)
        messages.success(request, f"{n} session(s) of {target.university_id} ended.")
    return redirect("rbac:security")


# --------------------------------------------------------------------------- security awareness (staff)
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def awareness(request):
    done = access.awareness_acknowledged(request.user)
    form = AwarenessForm(request.POST or None)
    if request.method == "POST" and form.is_valid() and not done:
        Consent.objects.create(
            user=request.user,
            policy_version=settings.SECURITY_AWARENESS_VERSION,
            purpose="security_awareness",
            given_at=timezone.now(),
        )
        audit.record(
            "security.awareness_acknowledged",
            actor=request.user,
            request=request,
            details={"version": settings.SECURITY_AWARENESS_VERSION},
        )
        access.forget_grants(request.user)
        messages.success(request, "Thank you. Your staff roles are now active.")
        return redirect("rbac:my_roles")
    return render(request, "rbac/awareness.html", {"form": form, "done": done})


# --------------------------------------------------------------------------- quarterly access review
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def access_review(request):
    """Heads of Department confirm or revoke the Lecturer/TA grants in their department each quarter."""
    from organisation.models import Department

    from . import review

    departments = [
        d
        for d in Department.objects.order_by("name")
        if access.has_perm(request.user, "role.assign_dept_staff", d)
    ]
    if not departments:
        raise PermissionDenied("role.assign_dept_staff")
    department = next((d for d in departments if str(d.pk) == request.GET.get("dept")), departments[0])
    if request.method == "POST":
        action = request.POST.get("action")
        try:
            if action in ("confirm", "revoke"):
                grant_obj = get_object_or_404(
                    UserRole.objects.select_related("role", "user"), pk=request.POST.get("grant")
                )
                if grant_obj not in [r.grant for r in review.department_grants(department)]:
                    raise PermissionDenied("access_review.grant")
                if action == "confirm":
                    review.confirm(actor=request.user, grant=grant_obj, request=request)
                else:
                    reason = (request.POST.get("reason") or "").strip()
                    if not reason:
                        raise ValidationError("Give a reason for revoking.")
                    services.revoke_role(
                        actor=request.user,
                        grant=grant_obj,
                        reason=f"[access review] {reason}",
                        request=request,
                    )
            elif action == "complete":
                summary = review.complete(actor=request.user, department=department, request=request)
                messages.success(request, f"Access review completed: {summary['grants']} grants confirmed.")
            else:
                raise ValidationError("Unknown action.")
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        return redirect(f"{reverse('rbac:access_review')}?{urlencode({'dept': department.pk})}")
    last = review.last_review(department)
    return render(
        request,
        "rbac/access_review.html",
        {
            "departments": departments,
            "department": department,
            "rows": review.department_grants(department),
            "last_review": last,
            "next_due": (last + review.REVIEW_EVERY) if last else None,
            "overdue": review.due(department),
        },
    )
