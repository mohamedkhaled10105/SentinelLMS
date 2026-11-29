"""Privacy pages: the notice, my data (consents and requests), the DPO queue and the breach
register."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from accounts import mfa
from audit import services as audit
from rbac import access

from . import services
from .forms import BreachForm, BreachUpdateForm, CodeForm, RequestForm, ResolveForm
from .models import Consent, DataSubjectRequest, PersonalDataBreach


def _own(request) -> None:
    if not access.has_any(request.user, "privacy.request_own"):
        raise PermissionDenied("privacy.request_own")


@never_cache
@login_required
def notice(request):
    return render(request, "privacy/notice.html", {"version": settings.PRIVACY_NOTICE_VERSION})


@never_cache
@login_required
def mine(request):
    _own(request)
    user = request.user
    return render(
        request,
        "privacy/mine.html",
        {
            "consents": Consent.objects.filter(user=user),
            "optional": [
                (key, label, key in services.active_consents(user))
                for key, label in services.OPTIONAL_PURPOSES.items()
            ],
            "requests": DataSubjectRequest.objects.filter(user=user).order_by("-created_at"),
            "form": RequestForm(),
            "now": timezone.now(),
        },
    )


@login_required
@require_POST
def consent(request, purpose):
    _own(request)
    try:
        services.set_optional_consent(
            user=request.user, purpose=purpose, given=request.POST.get("given") == "1", request=request
        )
    except ValidationError:
        raise Http404 from None
    messages.success(request, "Your choice was saved.")
    return redirect("privacy:mine")


@login_required
@require_POST
def request_new(request):
    _own(request)
    form = RequestForm(request.POST)
    if form.is_valid():
        try:
            services.create_request(user=request.user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, f"Request received. We will reply within {services.DSR_DAYS} days.")
    return redirect("privacy:mine")


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def export_download(request, pk):
    """The copy of someone's data is the most valuable thing an account thief could take, so it
    needs a fresh authenticator code even inside a signed-in session (step-up), is sent once
    as an attachment, never cached, and every attempt is audited."""
    dsr = get_object_or_404(DataSubjectRequest, pk=pk, user=request.user)  # someone else's: 404
    path = services.export_path(dsr)
    if path is None:
        raise Http404
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        device = mfa.confirmed_device(request.user)
        ok = device is not None and mfa.verify_totp(device, form.cleaned_data["code"])[0]
        if ok:
            dsr.export_downloaded_at = timezone.now()
            dsr.save(update_fields=["export_downloaded_at", "updated_at"])
            audit.record("privacy.export_download", actor=request.user, obj=dsr, request=request)
            response = FileResponse(
                path.open("rb"),
                as_attachment=True,
                filename="sentinellms-my-data.zip",
                content_type="application/zip",
            )
            response["Cache-Control"] = "no-store"
            return response
        audit.record(
            "privacy.export_download",
            outcome="denied",
            actor=request.user,
            obj=dsr,
            request=request,
            details={"reason": "bad_code"},
        )
        form.add_error("code", "That code is not valid. Use a new code from your app.")
    return render(request, "privacy/export.html", {"dsr": dsr, "form": form})


# --------------------------------------------------------------------------- DPO
@never_cache
@login_required
def queue(request):
    access.require(request, "privacy.handle_requests")
    open_states = [DataSubjectRequest.Status.RECEIVED, DataSubjectRequest.Status.IN_PROGRESS]
    qs = DataSubjectRequest.objects.select_related("user", "handled_by")
    return render(
        request,
        "privacy/queue.html",
        {
            "open": qs.filter(status__in=open_states).order_by("due_at"),
            "closed": qs.exclude(status__in=open_states).order_by("-resolved_at")[:30],
            "now": timezone.now(),
        },
    )


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def request_detail(request, pk):
    access.require(request, "privacy.handle_requests")
    dsr = get_object_or_404(DataSubjectRequest.objects.select_related("user", "handled_by"), pk=pk)
    form = ResolveForm(request.POST or None)
    if request.method == "POST":
        action = request.POST.get("action")
        try:
            if action == "start":
                services.start_request(dpo=request.user, dsr=dsr, request=request)
            elif action in ("complete", "reject") and form.is_valid():
                fn = services.complete_request if action == "complete" else services.reject_request
                kw = (
                    {"resolution": form.cleaned_data["resolution"]}
                    if action == "complete"
                    else {"reason": form.cleaned_data["resolution"]}
                )
                fn(dpo=request.user, dsr=dsr, request=request, **kw)
            else:
                raise ValidationError("Choose an action and record the outcome.")
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, "Request updated.")
            return redirect("privacy:request", pk=dsr.pk)
    return render(
        request,
        "privacy/request.html",
        {"dsr": dsr, "form": form, "own": dsr.user_id == request.user.pk, "now": timezone.now()},
    )


# --------------------------------------------------------------------------- breach register
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def breaches(request):
    access.require(request, "privacy.manage_breaches")
    form = BreachForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        breach = services.record_breach(actor=request.user, request=request, **form.cleaned_data)
        messages.warning(
            request,
            f"Breach recorded. Authority notification deadline: {breach.deadline:%d %b %Y %H:%M} UTC.",
        )
        return redirect("privacy:breach", pk=breach.pk)
    return render(
        request,
        "privacy/breaches.html",
        {
            "breaches": PersonalDataBreach.objects.select_related("reported_by"),
            "form": form,
            "now": timezone.now(),
        },
    )


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def breach(request, pk):
    access.require(request, "privacy.manage_breaches")
    item = get_object_or_404(PersonalDataBreach.objects.select_related("reported_by"), pk=pk)
    form = BreachUpdateForm(request.POST or None, instance=item)
    if request.method == "POST" and form.is_valid():
        data = {f: form.cleaned_data[f] for f in form.Meta.fields}
        services.update_breach(
            actor=request.user, breach=PersonalDataBreach.objects.get(pk=pk), request=request, **data
        )
        messages.success(request, "Breach record updated.")
        return redirect("privacy:breach", pk=pk)
    return render(request, "privacy/breach.html", {"b": item, "form": form, "now": timezone.now()})
