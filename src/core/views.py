"""Public, non-authenticated core views: home, health, security.txt, error pages."""
from __future__ import annotations

import logging

from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.http import require_GET

logger = logging.getLogger("sentinel.errors")


@require_GET
def home(request: HttpRequest) -> HttpResponse:
    return render(request, "core/home.html")


@require_GET
def healthz(request: HttpRequest) -> HttpResponse:
    # Liveness only: deliberately reveals nothing about versions or dependencies.
    return HttpResponse("ok", content_type="text/plain")


@require_GET
def security_txt(request: HttpRequest) -> HttpResponse:
    """RFC 9116 security.txt. Contact points at the disclosure page, so no personal
    e-mail address is published."""
    base = request.build_absolute_uri("/").rstrip("/")
    body = "\n".join(
        [
            f"Contact: {base}{reverse('core:security_report')}",
            f"Expires: {settings.SECURITY_TXT_EXPIRES}",
            "Preferred-Languages: en",
            f"Canonical: {base}/.well-known/security.txt",
            f"Policy: {base}{reverse('core:security_report')}",
            "",
        ]
    )
    return HttpResponse(body, content_type="text/plain; charset=utf-8")


@require_GET
def security_report(request: HttpRequest) -> HttpResponse:
    return render(request, "core/security_report.html")


# ---------------------------------------------------------------- generic error pages
# Never show stack traces or internals; show a reference ID that matches the log entry.

def _error(request: HttpRequest, status: int, title: str, message: str) -> HttpResponse:
    context = {"status": status, "title": title, "message": message,
               "reference": getattr(request, "request_id", "")}
    return render(request, "errors/error.html", context, status=status)


def bad_request(request, exception=None):
    return _error(request, 400, "Bad request", "The request could not be processed.")


def permission_denied(request, exception=None):
    return _error(request, 403, "Access denied", "You do not have permission to view this page.")


def page_not_found(request, exception=None):
    return _error(request, 404, "Page not found", "The page you requested does not exist.")


def server_error(request):
    logger.error("Unhandled server error", extra={"request_id": getattr(request, "request_id", "-")})
    return _error(request, 500, "Something went wrong",
                  "An unexpected error occurred. Please quote the reference below if you contact support.")


def csrf_failure(request, reason=""):
    logger.warning("CSRF failure", extra={"request_id": getattr(request, "request_id", "-")})
    return _error(request, 403, "Request blocked",
                  "Your session may have expired. Reload the page and try again.")
