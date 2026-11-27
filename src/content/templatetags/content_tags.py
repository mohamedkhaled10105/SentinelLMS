"""Rendering course text pages. The body is cleaned when saved AND again here, so even a value
changed directly in the database cannot inject script into a page (defence in depth)."""

from django import template
from django.utils.safestring import mark_safe

from content.sanitise import clean_html

register = template.Library()


@register.filter
def sanitised(html: str) -> str:
    # The only mark_safe in SentinelLMS, and it wraps the nh3 allow-list cleaner's output.
    return mark_safe(clean_html(html))  # noqa: S308  # nosec B308 B703  # nosemgrep: sentinel-no-mark-safe
