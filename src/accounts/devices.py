"""New-device detection for login alerts (proposal 7).

Each browser gets a random, HttpOnly `__Host-device` cookie. The server remembers only a hash
of it per user (in Redis, 400 days). A login from a browser whose cookie the user has never
logged in with triggers an e-mail alert. If Redis is ever emptied the worst case is extra
alerts, never missing ones.
"""

from __future__ import annotations

import hashlib
import secrets

from django.conf import settings
from django.core.cache import cache

TTL = 60 * 60 * 24 * 400
COOKIE_MAX_AGE = TTL


def _key(user_id) -> str:
    return f"sentinel:devices:{user_id}"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_and_remember(request, user) -> bool:
    """Return True if this is a new device for a user who has logged in before."""
    token = request.COOKIES.get(settings.SENTINEL_DEVICE_COOKIE, "")
    if len(token) != 43:  # token_urlsafe(32); anything else is missing or forged
        token = secrets.token_urlsafe(32)
        request._sentinel_device_cookie = token  # set on the response by SessionTrackingMiddleware
    known = cache.get(_key(user.pk)) or []
    digest = _hash(token)
    is_new = digest not in known
    if is_new:
        cache.set(_key(user.pk), [*known[-19:], digest], TTL)  # remember the last 20 devices
    return is_new and bool(known)


def set_cookie(response, token: str) -> None:
    response.set_cookie(
        settings.SENTINEL_DEVICE_COOKIE,
        token,
        max_age=COOKIE_MAX_AGE,
        secure=True,
        httponly=True,
        samesite="Lax",
        path="/",
    )
