"""Run SQL as one of the application database roles inside a test."""

from __future__ import annotations

from contextlib import contextmanager

from django.db import connection


@contextmanager
def db_role(role: str):
    """The test connection is a superuser; SET ROLE drops to lms_app / lms_readonly."""
    assert role in {"lms_app", "lms_readonly"}
    with connection.cursor() as cursor:
        cursor.execute(f"SET ROLE {role}")
        try:
            yield cursor
        finally:
            cursor.execute("RESET ROLE")
