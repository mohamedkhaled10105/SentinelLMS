"""Shared pytest fixtures."""

from __future__ import annotations

import pytest
from django.db import connection

from core.db import apply_database_privileges


@pytest.fixture(autouse=True)
def _clear_caches():
    """Lockout counters, sessions and indexes live in the (in-memory) cache: isolate tests."""
    from django.core.cache import caches

    for alias in ("default", "sessions"):
        caches[alias].clear()
    yield


@pytest.fixture(scope="session")
def django_db_setup(django_db_setup, django_db_blocker):
    """After the test database is migrated, make sure the application roles exist (they do in
    Docker; a bare CI PostgreSQL only has `postgres`) and apply the production grants, so the
    privilege tests check the real rules rather than a superuser's view."""
    with django_db_blocker.unblock():
        with connection.cursor() as cursor:
            for role in ("lms_app", "lms_readonly"):
                cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [role])
                if cursor.fetchone() is None:
                    cursor.execute(f"CREATE ROLE {role} NOLOGIN")
        apply_database_privileges()
