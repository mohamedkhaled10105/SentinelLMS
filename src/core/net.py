"""Client IP resolution behind Cloudflare -> cloudflared -> Nginx.

Nginx sets X-Real-IP from CF-Connecting-IP (trusting only cloudflared). Django trusts
X-Real-IP only when the TCP peer is a configured proxy, so a client cannot spoof its IP
by sending the header itself. Used by lockout (django-axes), rate limits and audit logs.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

from django.conf import settings
from django.http import HttpRequest


@lru_cache(maxsize=1)
def _trusted_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.ip_network(n, strict=False) for n in settings.SENTINEL_TRUSTED_PROXIES)


def _parse(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(request: HttpRequest) -> str | None:
    peer = _parse(request.META.get("REMOTE_ADDR"))
    if peer is None:
        return None
    if any(ipaddress.ip_address(peer) in net for net in _trusted_networks()):
        return _parse(request.META.get("HTTP_X_REAL_IP")) or peer
    return peer
