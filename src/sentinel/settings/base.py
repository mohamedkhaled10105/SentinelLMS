"""
SentinelLMS base settings, shared by every environment.

Secure by default: anything environment-specific (dev/test/prod) may only relax
settings explicitly, and prod.py re-asserts every hardening flag.
Secrets are read from files (Docker secrets under /run/secrets), never from
plain environment variables. See proposal Sections 5.1 to 5.3.
"""

from __future__ import annotations

import os
from pathlib import Path

from celery.schedules import crontab
from csp.constants import NONE, SELF
from django.core.exceptions import ImproperlyConfigured

from sentinel.secretfiles import read_secret, secrets_dir

BASE_DIR = Path(__file__).resolve().parent.parent.parent  # .../src
SECRETS_DIR = secrets_dir()


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise ImproperlyConfigured(f"Missing required environment variable {name}")
    return value


def env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def env_list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


# --------------------------------------------------------------------------- core
SECRET_KEY = read_secret("django_secret_key")
DEBUG = False
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS", "https://localhost:8443")

# The Django admin path is configurable and never the default "admin/".
ADMIN_URL = env("DJANGO_ADMIN_URL", "sentinel-admin/").strip("/") + "/"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "csp",
    "axes",  # brute-force lockout (proposal 5.2)
    # SentinelLMS apps (proposal Section 1.2)
    "core",
    "accounts",
    "rbac",
    "organisation",
    "courses",
    "content",
    "assessments",
    "communication",
    "attendance",
    "reports",
    "audit",
    "privacy",
]

MIDDLEWARE = [
    "core.middleware.RequestIDMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "csp.middleware.CSPMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Phase 2 (identity). Order matters: timeout first, then the first-login gate, then tracking.
    "accounts.middleware.IdleTimeoutMiddleware",
    "accounts.middleware.AccountSetupMiddleware",
    "accounts.middleware.SessionTrackingMiddleware",
    "rbac.middleware.DenialLoggingMiddleware",  # records refusals after the request rollback
    "axes.middleware.AxesMiddleware",  # last: turns a locked-out authenticate() into the lockout page
]

ROOT_URLCONF = "sentinel.urls"
WSGI_APPLICATION = "sentinel.wsgi.application"
AUTH_USER_MODEL = "accounts.User"
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",  # must be first: refuses locked-out credentials
    "django.contrib.auth.backends.ModelBackend",
]
LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "core:home"
LOGOUT_REDIRECT_URL = "accounts:login"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"  # domain models override with UUID PKs

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            # Auto-escaping is always on (Django default); |safe and mark_safe are
            # banned by the Semgrep rules in security/semgrep/.
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context_processors.sentinel",
                "rbac.context_processors.nav",
            ],
        },
    }
]

# --------------------------------------------------------------------------- database
# The application connects as lms_app (no DDL). Migrations run as lms_migrate in a
# separate one-off container. Both come from env + Docker secrets.
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("DB_NAME", "sentinel"),
        "USER": env("DB_USER", "lms_app"),
        "PASSWORD": read_secret(env("DB_PASSWORD_SECRET", "db_app_password")),
        "HOST": env("DB_HOST", "postgres"),
        "PORT": env("DB_PORT", "5432"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
        "ATOMIC_REQUESTS": True,  # every request is one transaction (proposal 5.2)
        "OPTIONS": {
            "sslmode": env("DB_SSLMODE", "prefer"),  # verify-full against the internal CA (Phase 10)
            **({"sslrootcert": env("DB_SSLROOTCERT", "")} if env("DB_SSLROOTCERT", "") else {}),
            "connect_timeout": 5,
            "application_name": "sentinel",
        },
    }
}


def _optional_secret(name: str) -> str:
    """Only `web` needs the read-only password; migrate/test containers do not mount it."""
    try:
        return read_secret(name)
    except ImproperlyConfigured:
        return ""


# Reports and dashboards (Phase 9) read through lms_readonly (proposal 5.3: "lms_readonly for
# reports"): PostgreSQL itself refuses password hashes, encrypted columns and credential tables
# there, so a bug in a report cannot leak them. In tests the alias mirrors the default connection
# and the tests drop to the role with SET ROLE.
DATABASES["reports"] = {
    **DATABASES["default"],
    "USER": env("DB_REPORTS_USER", "lms_readonly"),
    "PASSWORD": _optional_secret("db_readonly_password"),
    "ATOMIC_REQUESTS": False,
    "CONN_MAX_AGE": 0,
    "OPTIONS": {**DATABASES["default"]["OPTIONS"], "application_name": "sentinel-reports"},
    "TEST": {"MIRROR": "default"},
}
SENTINEL_REPORTS_DB = "reports"

# --------------------------------------------------------------------------- cache / sessions
REDIS_HOST = env("REDIS_HOST", "redis")
REDIS_PORT = env("REDIS_PORT", "6379")
REDIS_SCHEME = env("REDIS_SCHEME", "redis")  # rediss:// (TLS) in prod (Phase 10)
_REDIS_AUTH = f"lms:{read_secret('redis_password')}@"


def redis_url(db: int) -> str:
    return f"{REDIS_SCHEME}://{_REDIS_AUTH}{REDIS_HOST}:{REDIS_PORT}/{db}"


# Phase 10: rediss:// with the server certificate verified against the internal CA (hostname too).
TLS_CA = env("SENTINEL_TLS_CA", "")
REDIS_TLS = (
    {"ssl_ca_certs": TLS_CA, "ssl_cert_reqs": "required", "ssl_check_hostname": True}
    if REDIS_SCHEME == "rediss" and TLS_CA
    else {}
)
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": redis_url(0),
        "OPTIONS": REDIS_TLS,
    },
    "sessions": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": redis_url(1),
        "OPTIONS": REDIS_TLS,
    },
}

# Sessions live in Redis (proposal Section 3), never in a cookie.
SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_CACHE_ALIAS = "sessions"
SESSION_COOKIE_NAME = "__Host-sessionid"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 60 * 60  # ceiling; per-role idle timeouts (30/60 min) enforced in Phase 2
SESSION_SAVE_EVERY_REQUEST = True  # sliding idle timeout
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

CSRF_COOKIE_NAME = "__Host-csrftoken"
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True  # HTMX gets the token from the page (hx-headers), not the cookie
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "core.views.csrf_failure"

# --------------------------------------------------------------------------- passwords
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",  # Argon2id
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "accounts.validators.PasswordHistoryValidator", "OPTIONS": {"history": 5}},
    {"NAME": "accounts.validators.BreachedPasswordValidator"},
]
# NIST SP 800-63B: no composition rules, no forced expiry; length + breached + history checks.
PASSWORD_RESET_TIMEOUT = 30 * 60  # single-use reset link valid for 30 minutes (proposal 5.2)

# Have I Been Pwned range API (k-anonymity: only the first 5 hex chars of the SHA-1 leave).
SENTINEL_HIBP_ENABLED = env_bool("SENTINEL_HIBP_ENABLED", True)
SENTINEL_HIBP_URL = "https://api.pwnedpasswords.com/range/"
SENTINEL_HIBP_TIMEOUT = 3  # seconds; on error the check is skipped and logged (fail open)

# --------------------------------------------------------------------------- brute force (django-axes)
AXES_HANDLER = "axes.handlers.cache.AxesCacheHandler"  # counters in Redis, no extra DB writes
AXES_CACHE = "default"
AXES_FAILURE_LIMIT = 5
AXES_COOLOFF_TIME = 0.25  # hours = 15 minutes; the helpdesk can unlock earlier (Phase 3)
# The login form posts the university ID as "username" (authenticate(username=...)); without this
# axes would look for "university_id" (USERNAME_FIELD), find nothing and never lock (caught by tests).
AXES_USERNAME_FORM_FIELD = "username"
AXES_LOCKOUT_PARAMETERS = ["username"]  # per account; per-IP throttling is separate (accounts.throttle)
AXES_RESET_ON_SUCCESS = True
AXES_CLIENT_IP_CALLABLE = "core.net.client_ip"  # same trusted-proxy rules as everything else
AXES_LOCKOUT_CALLABLE = "accounts.views.lockout"
AXES_ENABLE_ADMIN = False
AXES_VERBOSE = False
# axes.W006 warns when lockout ignores the IP, because lockouts keyed on cookies or User-Agent can be
# dodged by rotating them. Ours is keyed on the account (cannot be rotated); per-IP limits are done by
# accounts.throttle with a higher threshold, since a whole campus can share one NAT address and a
# 5-strike IP lock would let one attacker lock everyone out.
SILENCED_SYSTEM_CHECKS = ["axes.W006"]
SENTINEL_IP_FAILURE_LIMIT = 20  # failed logins from one IP (any accounts) within the window below
SENTINEL_IP_FAILURE_WINDOW = 15 * 60

# --------------------------------------------------------------------------- MFA and sessions
SENTINEL_MFA_ISSUER = "SentinelLMS"
SENTINEL_MFA_PENDING_SECONDS = 300  # password accepted -> code must follow within 5 minutes
SENTINEL_RECOVERY_CODES = 10
SENTINEL_IDLE_MINUTES_DEFAULT = 60  # students; staff roles set 30 in roles.session_idle_minutes
SENTINEL_DEVICE_COOKIE = "__Host-device"
PRIVACY_NOTICE_VERSION = "2026-12"  # Phase 8: FERPA rights, purposes, breach notice
SECURITY_AWARENESS_VERSION = "2026-11"  # staff roles stay inactive until this is acknowledged
# Public base URL for links in e-mails sent outside a request (invitations).
SENTINEL_PUBLIC_URL = env("SENTINEL_PUBLIC_URL", "https://localhost:8443")

# --------------------------------------------------------------------------- HTTPS and headers
# Nginx terminates TLS and always overwrites X-Forwarded-Proto, so trusting it is safe.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31_536_000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SECURE_REDIRECT_EXEMPT = [r"^healthz$"]  # container health check over plain HTTP inside the app network

# Sent by core.middleware.SecurityHeadersMiddleware
PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=()"
)

# Content Security Policy (django-csp 4): self only, no inline script, no framing.
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": [SELF],
        "script-src": [SELF],
        "style-src": [SELF],
        "img-src": [SELF, "data:"],  # Bootstrap form controls use data: SVGs
        "font-src": [SELF],
        "connect-src": [SELF],
        "form-action": [SELF],
        "frame-ancestors": [NONE],
        "base-uri": [NONE],
        "object-src": [NONE],
        "upgrade-insecure-requests": True,
    },
}

# --------------------------------------------------------------------------- uploads / request limits
DATA_UPLOAD_MAX_MEMORY_SIZE = 2_621_440  # 2.5 MB non-file request body
DATA_UPLOAD_MAX_NUMBER_FIELDS = 500
FILE_UPLOAD_MAX_MEMORY_SIZE = 2_621_440
FILE_UPLOAD_PERMISSIONS = 0o640
SENTINEL_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB (proposal 5.2)
# Uploaded files: outside the web root and the code, on the LUKS-encrypted data disk in the VM.
# New uploads wait in quarantine/ until ClamAV says they are clean, then move to clean/.
SENTINEL_FILESTORE = env("SENTINEL_FILESTORE", "/srv/filestore")

# Phase 11: central logs (Loki on the mon network) and the nightly hashed export directory.
LOKI_URL = env("LOKI_URL", "http://loki:3100")
SENTINEL_LOG_EXPORT_DIR = env("SENTINEL_LOG_EXPORT_DIR", "/exports")
SENTINEL_CLAMD_HOST = env("CLAMD_HOST", "clamav")
SENTINEL_CLAMD_PORT = int(env("CLAMD_PORT", "3310"))
SENTINEL_CLAMD_TIMEOUT = 120  # seconds for one scan
FILE_STORE_ROOT = Path(env("SENTINEL_FILE_STORE", "/srv/filestore"))  # outside any web root

# --------------------------------------------------------------------------- static files
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
# Phase 13 (ZAP 10098): WhiteNoise sends 'Access-Control-Allow-Origin: *' on static files by default.
# Nothing outside SentinelLMS needs our static files, so no cross-origin access is granted.
WHITENOISE_ALLOW_ALL_ORIGINS = False


def _static_file_headers(headers, path, url):
    """Phase 13 (ZAP 90004): WhiteNoise answers before our middleware, so static files get the
    Cross-Origin-Resource-Policy header here."""
    headers["Cross-Origin-Resource-Policy"] = "same-origin"


WHITENOISE_ADD_HEADERS_FUNCTION = _static_file_headers
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# --------------------------------------------------------------------------- i18n
LANGUAGE_CODE = "en-gb"
TIME_ZONE = "UTC"  # all timestamps stored and logged in UTC (proposal 5.7)
USE_I18N = True
USE_TZ = True

# --------------------------------------------------------------------------- e-mail
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST = env("EMAIL_HOST", "mailpit")
EMAIL_PORT = int(env("EMAIL_PORT", "1025"))
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", False)
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "SentinelLMS <no-reply@sentinellms.localhost>")
SERVER_EMAIL = DEFAULT_FROM_EMAIL

# --------------------------------------------------------------------------- Celery
CELERY_BROKER_URL = redis_url(2)
CELERY_RESULT_BACKEND = redis_url(3)
if REDIS_TLS:
    import ssl

    _CELERY_TLS = {"ssl_cert_reqs": ssl.CERT_REQUIRED, "ssl_ca_certs": TLS_CA}
    CELERY_BROKER_USE_SSL = _CELERY_TLS
    CELERY_REDIS_BACKEND_USE_SSL = _CELERY_TLS
CELERY_TASK_SERIALIZER = "json"  # never pickle
CELERY_RESULT_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_TIME_LIMIT = 300
CELERY_WORKER_HIJACK_ROOT_LOGGER = False
# Schedule kept in code (no DB tables). Run by the `beat` service.
CELERY_BEAT_SCHEDULE: dict = {
    "verify-audit-chain-daily": {
        "task": "audit.tasks.verify_audit_chain",
        "schedule": crontab(hour=2, minute=15),  # 02:15 UTC
    },
    "privacy-retention-nightly": {
        "task": "privacy.tasks.retention",
        "schedule": crontab(hour=3, minute=0),
    },
    "privacy-breach-deadlines-hourly": {
        "task": "privacy.tasks.breach_deadlines",
        "schedule": crontab(minute=5),
    },
}

# --------------------------------------------------------------------------- field encryption (Phase 1)
# Fernet keys (newest first, one per line) for (enc) columns; read lazily by core.crypto.
SENTINEL_FERNET_KEYS_SECRET = "fernet_keys"  # noqa: S105  # secret *file name*, not a secret
# Separate HMAC key for blind indexes (equality lookups on encrypted values, e.g. national_id).
SENTINEL_BLIND_INDEX_SECRET = "blind_index_key"  # noqa: S105  # secret *file name*

# --------------------------------------------------------------------------- network trust
# Only these proxies may tell us the client IP (Nginx on the app network).
# Used by core.net.client_ip(); Cloudflare -> cloudflared -> Nginx sets X-Real-IP.
SENTINEL_TRUSTED_PROXIES = env_list("SENTINEL_TRUSTED_PROXIES", "172.30.1.0/24")

# --------------------------------------------------------------------------- security.txt (RFC 9116)
SECURITY_TXT_EXPIRES = env("SECURITY_TXT_EXPIRES", "2027-06-30T23:59:59Z")

# --------------------------------------------------------------------------- logging
# JSON to stdout -> Docker -> Grafana Alloy -> Loki (Phase 11). Secrets are masked.
LOG_LEVEL = env("DJANGO_LOG_LEVEL", "INFO")
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "request_id": {"()": "core.logging.RequestIDFilter"},
        "mask": {"()": "core.logging.SensitiveDataFilter"},
    },
    "formatters": {
        "json": {
            "()": "core.logging.UTCJsonFormatter",
            "fmt": "%(asctime)s %(levelname)s %(name)s %(message)s %(request_id)s",
            "rename_fields": {"asctime": "time", "levelname": "level", "name": "logger"},
            "datefmt": "%Y-%m-%dT%H:%M:%SZ",
        },
    },
    "handlers": {
        "stdout": {
            "class": "logging.StreamHandler",
            "formatter": "json",
            "filters": ["request_id", "mask"],
        },
    },
    "root": {"handlers": ["stdout"], "level": LOG_LEVEL},
    "loggers": {
        "django.security": {"handlers": ["stdout"], "level": "INFO", "propagate": False},
        "django.request": {"handlers": ["stdout"], "level": "WARNING", "propagate": False},
        "sentinel": {"handlers": ["stdout"], "level": LOG_LEVEL, "propagate": False},
    },
}
