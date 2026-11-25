"""Log every refused request (proposal 5.7: "permission denials" are logged events).

Every request runs in one database transaction (ATOMIC_REQUESTS). A view that refuses access
raises PermissionDenied, which ROLLS BACK that transaction, so a security event written inside
the view would be erased together with everything else. process_exception runs after the
rollback, in autocommit mode, so the record written here always survives. (Found by the Phase 3
tests: before this, refusals left no trace.)
"""

from __future__ import annotations

import logging

from django.core.exceptions import PermissionDenied

from .access import log_denied

logger = logging.getLogger("sentinel.security")


class DenialLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if isinstance(exception, PermissionDenied):
            perm = str(exception)[:100] or "unspecified"
            try:
                log_denied(request, perm)
            except Exception:  # never turn a 403 into a 500; the log line below still records it
                logger.exception("denial_logging_failed")
            logger.warning("permission_denied", extra={"permission": perm, "path": request.path[:200]})
        return None  # let Django render the normal 403 page
