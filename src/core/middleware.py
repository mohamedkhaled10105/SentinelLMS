"""Cross-cutting request middleware: request IDs and extra security headers."""
from __future__ import annotations

import re
import uuid
from contextvars import ContextVar

from django.conf import settings

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")
_VALID_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class RequestIDMiddleware:
    """Gives every request an ID (reusing Nginx's $request_id when well-formed), exposes it
    to logs and error pages, and returns it in the X-Request-ID response header."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_REQUEST_ID", "")
        rid = incoming if _VALID_ID.match(incoming) else uuid.uuid4().hex
        request.request_id = rid
        token = request_id_var.set(rid)
        try:
            response = self.get_response(request)
        finally:
            request_id_var.reset(token)
        response["X-Request-ID"] = rid
        return response


class SecurityHeadersMiddleware:
    """Headers Django does not set itself. Nginx sets the same ones as a second layer."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", settings.PERMISSIONS_POLICY)
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        # Phase 13 (ZAP 90004): cross-origin isolation. Every script, style and image is served
        # from our own origin, so requiring CORP for embedded resources breaks nothing.
        response.setdefault("Cross-Origin-Embedder-Policy", "require-corp")
        if getattr(request, "user", None) is not None and request.user.is_authenticated:
            # Authenticated pages may hold personal data: never cache them.
            response.setdefault("Cache-Control", "no-store")
        return response
