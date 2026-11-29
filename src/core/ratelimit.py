"""Per-user hourly limits in Redis (proposal 5.2: rate limits on submissions and messages)."""

from __future__ import annotations

from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.utils import timezone


def hit(name: str, user, limit: int, message: str, *, key: str | None = None) -> None:
    """Count one action for `user` (or another `key`, e.g. an IP) in the current clock hour;
    refuse once `limit` is reached."""
    who = key if key is not None else user.pk
    key = f"sentinel:rl:{name}:{who}:{timezone.now():%Y%m%d%H}"
    count = cache.get_or_set(key, 0, 3600)
    if count >= limit:
        raise ValidationError(message)
    cache.incr(key)
