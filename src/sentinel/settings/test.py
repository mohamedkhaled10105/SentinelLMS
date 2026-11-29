"""pytest settings: real PostgreSQL (schema features such as triggers matter),
in-memory cache, fast hasher. Security flags stay as in base."""
from .base import *  # noqa: F403

CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "default"},
    "sessions": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "sessions"},
}
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # tests only: speed
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
CELERY_TASK_ALWAYS_EAGER = True
ALLOWED_HOSTS = ["testserver", "localhost"]
STORAGES["staticfiles"] = {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}  # noqa: F405
SENTINEL_HIBP_ENABLED = False  # tests mock the API explicitly; never call the internet from CI
# Reports use the test connection (a second connection would not see the test transaction);
# the tests drop to lms_readonly with SET ROLE to prove the queries need nothing more.
del DATABASES["reports"]  # noqa: F405
SENTINEL_REPORTS_DB = "default"
