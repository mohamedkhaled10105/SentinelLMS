"""Index of each user's active sessions, so users can see them and sign the others out
(proposal 7), and so a password reset can end every session (proposal 5.2).

Sessions themselves live in Redis (cache backend), which cannot be listed per user, so we keep
a small per-user index in the cache next to them. The browser never sees the raw session key
on the sessions page: entries are identified by a hash.
"""

from __future__ import annotations

import hashlib
from importlib import import_module

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

from core.net import client_ip

INDEX_TTL = 60 * 60 * 24 * 14
TOUCH_EVERY = 60  # seconds between last-seen updates


def _store():
    return import_module(settings.SESSION_ENGINE).SessionStore


def _key(user_id) -> str:
    return f"sentinel:sessions:{user_id}"


def public_id(session_key: str) -> str:
    return hashlib.sha256(session_key.encode()).hexdigest()[:16]


def _describe_agent(agent: str) -> str:
    agent = agent or ""
    browser = next((b for b in ("Edg", "Firefox", "Chrome", "Safari") if b in agent), "Browser")
    browser = {"Edg": "Edge"}.get(browser, browser)
    system = next(
        (s for s in ("Windows", "Android", "iPhone", "Mac OS", "Linux") if s in agent), "unknown OS"
    )
    return f"{browser} on {system.replace('Mac OS', 'macOS')}"


def register(request, user) -> None:
    index = cache.get(_key(user.pk)) or {}
    now = timezone.now().isoformat()
    index[request.session.session_key] = {
        "ip": client_ip(request) or "",
        "device": _describe_agent(request.META.get("HTTP_USER_AGENT", "")),
        "created": now,
        "last_seen": now,
    }
    cache.set(_key(user.pk), index, INDEX_TTL)


def touch(request) -> None:
    session = request.session
    now = timezone.now().timestamp()
    if now - session.get("_seen", 0) < TOUCH_EVERY:
        return
    session["_seen"] = now
    index = cache.get(_key(request.user.pk)) or {}
    entry = index.get(session.session_key)
    if entry is not None:
        entry["last_seen"] = timezone.now().isoformat()
        entry["ip"] = client_ip(request) or entry["ip"]
        cache.set(_key(request.user.pk), index, INDEX_TTL)


def remove(user_id, session_key: str | None) -> None:
    index = cache.get(_key(user_id)) or {}
    if session_key in index:
        del index[session_key]
        cache.set(_key(user_id), index, INDEX_TTL)


def active(user, current_key: str | None = None) -> list[dict]:
    """Live sessions, newest first; dead entries (expired in Redis) are pruned."""
    store = _store()
    index = cache.get(_key(user.pk)) or {}
    live = {k: v for k, v in index.items() if store().exists(k)}
    if live.keys() != index.keys():
        cache.set(_key(user.pk), live, INDEX_TTL)
    rows = [{**v, "id": public_id(k), "current": k == current_key} for k, v in live.items()]
    return sorted(rows, key=lambda r: r["last_seen"], reverse=True)


def end_sessions(user, keep_key: str | None = None) -> int:
    """Delete every session of `user` except `keep_key`. Returns how many were ended."""
    store = _store()
    index = cache.get(_key(user.pk)) or {}
    ended = 0
    for session_key in list(index):
        if session_key == keep_key:
            continue
        store(session_key=session_key).delete()
        del index[session_key]
        ended += 1
    cache.set(_key(user.pk), index, INDEX_TTL)
    return ended
