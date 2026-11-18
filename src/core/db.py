"""Least-privilege grants for the three database roles (proposal Section 5.3).

Runs after every `manage.py migrate` (post_migrate signal), so new tables are covered and an
accidental manual GRANT is undone on the next deploy. Idempotent; skips roles that do not
exist (e.g. a CI database that only has the postgres superuser, until the tests create them).

* lms_app       DML on every table, but insert-only on audit_log and grade_changes, and no
                write access to django_migrations. No DDL (it owns nothing).
* lms_readonly  SELECT for reports, except credential tables, and only non-sensitive columns
                of users (no password hash, no encrypted national ID or phone).
"""

from __future__ import annotations

from django.db import connections

APPEND_ONLY_TABLES = ("audit_log", "grade_changes")
CREDENTIAL_TABLES = ("mfa_devices", "recovery_codes", "password_history")
READONLY_USER_COLUMNS = ("id", "university_id", "name", "email", "is_active", "created_at", "updated_at")


def _role_exists(cursor, role: str) -> bool:
    sql = "SELECT 1 FROM pg_roles WHERE rolname = %s"
    cursor.execute(sql, [role])  # nosemgrep: sentinel-no-raw-sql  # catalog query, parameterised
    return cursor.fetchone() is not None


def _existing(cursor, tables) -> list[str]:
    cursor.execute(  # nosemgrep: sentinel-no-raw-sql  # catalog query, parameterised
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY(%s)", [list(tables)]
    )
    return [row[0] for row in cursor.fetchall()]


def apply_database_privileges(using: str = "default") -> list[str]:
    """Apply the grants and return the statements executed (for logging and tests)."""
    connection = connections[using]
    if connection.vendor != "postgresql":
        return []
    executed: list[str] = []
    # S608/B608 below: identifiers come only from this module's constants (and pg_tables), never
    # from user input; identifiers cannot be bound as query parameters.
    with connection.cursor() as cursor:

        def run(sql: str) -> None:
            cursor.execute(sql)  # nosemgrep: sentinel-no-raw-sql  # GRANT/REVOKE have no ORM form
            executed.append(sql)

        if _role_exists(cursor, "lms_app"):
            run("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lms_app")
            run("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lms_app")
            for table in _existing(cursor, APPEND_ONLY_TABLES):
                run(f'REVOKE UPDATE, DELETE, TRUNCATE ON "{table}" FROM lms_app')  # noqa: S608
            if _existing(cursor, ["django_migrations"]):
                run('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON "django_migrations" FROM lms_app')

        if _role_exists(cursor, "lms_readonly"):
            run("GRANT SELECT ON ALL TABLES IN SCHEMA public TO lms_readonly")
            for table in _existing(cursor, CREDENTIAL_TABLES):
                run(f'REVOKE SELECT ON "{table}" FROM lms_readonly')  # noqa: S608  # nosec B608
            if _existing(cursor, ["users"]):
                run('REVOKE SELECT ON "users" FROM lms_readonly')
                cols = ", ".join(f'"{c}"' for c in READONLY_USER_COLUMNS)
                run(f'GRANT SELECT ({cols}) ON "users" TO lms_readonly')  # noqa: S608
    return executed


def on_post_migrate(sender, using="default", **kwargs) -> None:
    apply_database_privileges(using)
