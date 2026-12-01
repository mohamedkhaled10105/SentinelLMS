"""Build the small SVG sprite of Bootstrap Icons that SentinelLMS uses.

The full Bootstrap Icons sprite is about 700 KB; pages only need a few dozen icons, so this copies
just those into one <symbol> each. The icons come from the npm tarball (integrity checked by npm):

    npm pack bootstrap-icons@1.11.3
    tar -xzf bootstrap-icons-1.11.3.tgz
    python scripts/build_icon_sprite.py package

Templates use them through templates/_icon.html:  {% include "_icon.html" with name="book" %}
(an <svg><use href=".../icons.svg#book"> on our own origin, so the CSP and COEP allow it).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ICONS = [
    "shield-lock", "shield-check", "shield-exclamation", "book", "journal-text", "mortarboard",
    "calendar-event", "clipboard-check", "chat-dots", "person-badge", "file-earmark-lock", "bar-chart",
    "building", "search", "file-earmark-check", "people", "inbox", "exclamation-triangle",
    "pencil-square", "lock", "gear", "person-gear", "card-checklist", "headset", "box-arrow-right",
    "person-circle", "easel", "clock-history", "key",
]
OUT = Path(__file__).resolve().parents[1] / "src" / "static" / "vendor" / "bootstrap-icons"


def main(package: Path) -> None:
    symbols = []
    for name in ICONS:
        svg = (package / "icons" / f"{name}.svg").read_text(encoding="utf-8")
        view_box = re.search(r'viewBox="([^"]+)"', svg).group(1)
        inner = re.search(r"<svg[^>]*>(.*)</svg>", svg, re.S).group(1).strip()
        symbols.append(f'<symbol id="{name}" viewBox="{view_box}">{inner}</symbol>')
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "icons.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(symbols) + "\n</svg>\n", encoding="utf-8"
    )
    (OUT / "LICENSE").write_text((package / "LICENSE").read_text(encoding="utf-8"), encoding="utf-8")
    print(f"{len(symbols)} icons -> {OUT / 'icons.svg'}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
