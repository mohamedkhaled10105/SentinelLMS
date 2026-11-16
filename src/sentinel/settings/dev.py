"""Local development on Docker Desktop. Still served over HTTPS by Nginx + ModSecurity,
so __Host- cookies, CSP and the WAF behave exactly as in production."""
from .base import *  # noqa: F403

DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
# HSTS on "localhost" would pin every local project to HTTPS in your browser for a year.
SECURE_HSTS_SECONDS = 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False
LOGGING["root"]["level"] = "DEBUG" if env_bool("DJANGO_SQL_DEBUG") else "INFO"  # noqa: F405
