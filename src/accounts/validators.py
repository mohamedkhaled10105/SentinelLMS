"""Password validators (proposal 5.2 and 7, NIST SP 800-63B).

* BreachedPasswordValidator: refuses passwords seen in public breaches, using the Have I Been
  Pwned range API with k-anonymity. Only the first 5 hex characters of the password's SHA-1
  leave the server, so HIBP never learns the password or even its full hash; the response is
  padded so its size reveals nothing either. If the API cannot be reached the check is skipped
  and logged (fail open), because a third-party outage must not lock everyone out of password
  changes; Django's common-password list still applies.
* PasswordHistoryValidator: blocks the current and last N passwords (stored only as hashes).
"""

from __future__ import annotations

import hashlib
import logging
import urllib.request

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ValidationError

logger = logging.getLogger("sentinel.security")


def pwned_count(password: str) -> int | None:
    """Times the password appears in known breaches, or None if the check could not run."""
    # SHA-1 is what the HIBP range API is keyed on; it is a lookup key here, not password storage.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324  # nosec B324
    prefix, suffix = digest[:5], digest[5:]
    # S310: the URL is a fixed https:// constant from settings plus a hex prefix, never user input.
    request = urllib.request.Request(  # noqa: S310
        settings.SENTINEL_HIBP_URL + prefix,
        headers={"Add-Padding": "true", "User-Agent": "SentinelLMS-password-check"},
    )
    try:
        # nosemgrep: sentinel-no-server-side-fetch  # constant host; only a 5-char hash prefix is sent
        with urllib.request.urlopen(request, timeout=settings.SENTINEL_HIBP_TIMEOUT) as response:  # noqa: S310  # nosec B310
            body = response.read().decode("utf-8")
    except (OSError, ValueError):
        logger.warning("hibp_unavailable")
        return None
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count.strip() or 0)
    return 0


class BreachedPasswordValidator:
    def validate(self, password, user=None):
        if not settings.SENTINEL_HIBP_ENABLED:
            return
        count = pwned_count(password)
        if count:
            raise ValidationError(
                "This password has appeared in a data breach, so attackers try it first. "
                "Please choose a different one.",
                code="password_breached",
            )

    def get_help_text(self):
        return "Your password must not appear in known data breaches."


class PasswordHistoryValidator:
    def __init__(self, history: int = 5):
        self.history = history

    def _recent_hashes(self, user):
        from accounts.models import PasswordHistory

        if user is None or user.pk is None:
            return []
        return list(
            PasswordHistory.objects.filter(user=user)
            .order_by("-created_at")
            .values_list("password_hash", flat=True)[: self.history]
        )

    def validate(self, password, user=None):
        if user is None:
            return
        current = [user.password] if user.pk and user.has_usable_password() else []
        for old_hash in current + self._recent_hashes(user):
            if check_password(password, old_hash):
                raise ValidationError(
                    f"You cannot reuse your current password or any of your last {self.history}.",
                    code="password_reused",
                )

    def password_changed(self, password, user=None):
        """Called by Django after every successful password change: remember its hash."""
        from accounts.models import PasswordHistory

        if user is None or user.pk is None:
            return
        PasswordHistory.objects.create(user=user, password_hash=make_password(password))
        keep = (
            PasswordHistory.objects.filter(user=user)
            .order_by("-created_at")
            .values_list("pk", flat=True)[: self.history]
        )
        PasswordHistory.objects.filter(user=user).exclude(pk__in=list(keep)).delete()

    def get_help_text(self):
        return f"You cannot reuse any of your last {self.history} passwords."
