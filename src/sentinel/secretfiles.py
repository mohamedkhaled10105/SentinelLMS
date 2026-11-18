"""Reading Docker secrets (files under /run/secrets). Shared by settings and runtime code.

Kept outside the settings package so application code (e.g. core.crypto) can read secrets
lazily, at first use, instead of every key having to exist when settings are imported.
"""

from __future__ import annotations

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured


def secrets_dir() -> Path:
    return Path(os.environ.get("SENTINEL_SECRETS_DIR", "/run/secrets"))


def read_secret(name: str) -> str:
    """Read a Docker secret. `<NAME>_FILE` env var may point to another path (CI, tests)."""
    override = os.environ.get(f"{name.upper()}_FILE")
    path = Path(override) if override else secrets_dir() / name
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ImproperlyConfigured(f"Secret '{name}' not readable at {path}") from exc
    if not value:
        raise ImproperlyConfigured(f"Secret '{name}' at {path} is empty")
    return value
