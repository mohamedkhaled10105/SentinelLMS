#!/usr/bin/env python3
"""Create throwaway secrets for CI runs: `python scripts/ci_secrets.py <dir> <db-password>`."""
import base64
import secrets
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
(out / "django_secret_key").write_text(secrets.token_urlsafe(64))
(out / "db_password").write_text(sys.argv[2])
(out / "redis_password").write_text(secrets.token_urlsafe(32))
(out / "fernet_keys").write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
(out / "blind_index_key").write_text(secrets.token_urlsafe(48))
print(f"CI secrets written to {out}")
