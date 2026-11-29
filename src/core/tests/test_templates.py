"""The CSP allows styles and scripts only from files on our own origin (no 'unsafe-inline'), so
inline style attributes and inline <style>/<script> blocks would be silently blocked in the
browser. Catch them at test time instead (found in Phase 6, when inline widths were ignored)."""

import re
from pathlib import Path

from django.conf import settings

TEMPLATES = Path(settings.BASE_DIR) / "templates"
COMMENT = re.compile(r"\{#.*?#\}")  # template comments may mention <style> in prose
INLINE = re.compile(r"""\sstyle\s*=|<style\b|<script\b(?![^>]*\bsrc=)|\son[a-z]+\s*=""", re.IGNORECASE)


def test_templates_have_no_inline_styles_scripts_or_event_handlers():
    offenders = []
    for path in TEMPLATES.rglob("*.html"):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if INLINE.search(COMMENT.sub("", line)):
                offenders.append(f"{path.relative_to(TEMPLATES)}:{n}: {line.strip()[:100]}")
    assert not offenders, "\n".join(offenders)
