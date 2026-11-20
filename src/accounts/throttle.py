"""Per-IP login throttling (proposal 5.2), on top of the per-account lockout by django-axes.

Axes stops many guesses against ONE account; this stops one address spraying a few guesses
against MANY accounts (password spraying). The limit is generous because a whole campus can
share one public IP behind NAT. Nginx (10 req/min on login) and Cloudflare are further layers.
"""

from __future__ import annotations

from django.conf import settings
from django.core.cache import cache


def _key(ip: str | None) -> str:
    return f"sentinel:ipfail:{ip or 'unknown'}"


def ip_blocked(ip: str | None) -> bool:
    return (cache.get(_key(ip)) or 0) >= settings.SENTINEL_IP_FAILURE_LIMIT


def record_failure(ip: str | None) -> int:
    key = _key(ip)
    if cache.add(key, 1, settings.SENTINEL_IP_FAILURE_WINDOW):
        return 1
    try:
        return cache.incr(key)
    except ValueError:  # expired between add() and incr()
        cache.set(key, 1, settings.SENTINEL_IP_FAILURE_WINDOW)
        return 1
