"""Untrusted rich text and links in course materials (proposal 5.2: output encoding, no XSS)."""

from __future__ import annotations

from urllib.parse import urlsplit

import nh3
from django.core.exceptions import ValidationError

# A small, boring set of formatting tags. No style, no class, no images, no iframes, no forms.
ALLOWED_TAGS = {
    "p",
    "br",
    "strong",
    "em",
    "b",
    "i",
    "u",
    "ul",
    "ol",
    "li",
    "h2",
    "h3",
    "h4",
    "blockquote",
    "code",
    "pre",
    "a",
    "hr",
}
ALLOWED_ATTRIBUTES = {"a": {"href"}}


def clean_html(html: str) -> str:
    """Strip every tag and attribute not on the allow-list; links may only be https://.
    Scripts, event handlers (onclick=...), javascript: URLs and CSS are removed."""
    return nh3.clean(
        html or "",
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        url_schemes={"https"},
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
    )


def check_link(url: str) -> str:
    """External links must be https:// with a host name (no javascript:, data:, http:, file:)."""
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValidationError("Links must start with https:// and must not contain a user name or password.")
    return url
