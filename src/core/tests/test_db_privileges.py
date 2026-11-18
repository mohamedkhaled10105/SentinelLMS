"""Phase 1: least-privilege database roles (proposal Section 5.3)."""

import pytest
from django.db import ProgrammingError, transaction

from core.tests import factories
from core.tests.dbroles import db_role

pytestmark = pytest.mark.django_db


def _denied(cursor, sql, params=None):
    with pytest.raises(ProgrammingError, match="permission denied|must be owner"), transaction.atomic():
        cursor.execute(sql, params)


def test_lms_app_has_no_ddl():
    with db_role("lms_app") as c:
        _denied(c, "CREATE TABLE evil (id int)")
        _denied(c, "DROP TABLE grades")
        _denied(c, "ALTER TABLE grades ADD COLUMN evil int")


def test_lms_app_cannot_tamper_with_migration_history():
    with db_role("lms_app") as c:
        _denied(c, "DELETE FROM django_migrations")
        _denied(c, "INSERT INTO django_migrations (app, name, applied) VALUES ('x', 'y', now())")


def test_lms_app_can_do_normal_dml():
    u = factories.user()
    with db_role("lms_app") as c:
        c.execute("UPDATE users SET failed_logins = 1 WHERE id = %s", [u.pk])
        c.execute("SELECT failed_logins FROM users WHERE id = %s", [u.pk])
        assert c.fetchone()[0] == 1


def test_readonly_role_cannot_see_credentials_or_encrypted_columns():
    factories.user(national_id="29801011234567")
    with db_role("lms_readonly") as c:
        c.execute("SELECT university_id, name FROM users")
        assert c.fetchall()
        _denied(c, "SELECT password_hash FROM users")
        _denied(c, "SELECT national_id FROM users")
        _denied(c, "SELECT * FROM mfa_devices")
        _denied(c, "SELECT * FROM recovery_codes")
        _denied(c, "UPDATE courses SET title = 'x'")
