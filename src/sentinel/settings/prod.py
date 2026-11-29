"""Production (Ubuntu VM behind Cloudflare Tunnel -> Nginx + ModSecurity).
Re-asserts every hardening flag so nothing relaxed elsewhere can leak into prod.
`python manage.py check --deploy --fail-level WARNING` must pass (CI enforces it)."""
from .base import *  # noqa: F403

DEBUG = False
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31_536_000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
DATABASES["default"]["OPTIONS"]["sslmode"] = env("DB_SSLMODE", "verify-full")  # noqa: F405
DATABASES["reports"]["OPTIONS"]["sslmode"] = DATABASES["default"]["OPTIONS"]["sslmode"]  # noqa: F405

