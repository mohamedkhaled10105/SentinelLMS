"""Subresource Integrity for self-hosted assets (proposal 5.1).

Usage:  <script src="{% static p %}" integrity="{% sri p %}" defer></script>
The hash is computed from the exact file that will be served (the hashed copy in
STATIC_ROOT when the manifest storage is active, otherwise the source file).
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from django import template
from django.contrib.staticfiles import finders
from django.contrib.staticfiles.storage import staticfiles_storage

register = template.Library()


@lru_cache(maxsize=256)
def _integrity(path: str) -> str:
    data: bytes | None = None
    try:
        stored = staticfiles_storage.stored_name(path)  # manifest storage (prod)
        with staticfiles_storage.open(stored) as fh:
            data = fh.read()
    except (AttributeError, ValueError, OSError):
        source = finders.find(path)
        if source is None:
            raise template.TemplateSyntaxError(f"SRI: static file '{path}' not found") from None
        with open(source, "rb") as fh:
            data = fh.read()
    digest = base64.b64encode(hashlib.sha384(data).digest()).decode()
    return f"sha384-{digest}"


@register.simple_tag
def sri(path: str) -> str:
    return _integrity(path)
