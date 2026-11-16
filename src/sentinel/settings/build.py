"""Used only inside `docker build` to run collectstatic. No secrets exist at build time,
so this module supplies throwaway values; it is never used to serve requests."""
import os
import tempfile
from pathlib import Path

_tmp = Path(tempfile.mkdtemp())
for _name in ("django_secret_key", "db_app_password", "redis_password"):
    (_tmp / _name).write_text("build-time-placeholder-not-a-secret-" + _name, encoding="utf-8")
os.environ["SENTINEL_SECRETS_DIR"] = str(_tmp)

from .base import *  # noqa: E402,F403
