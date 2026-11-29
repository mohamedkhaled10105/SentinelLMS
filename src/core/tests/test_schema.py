"""Phase 1: the schema matches proposal Section 3 (36 tables, UUID keys, timestamps, soft delete)."""

import pytest
from django.db import connection

pytestmark = pytest.mark.django_db

PROPOSAL_TABLES = {
    # Identity
    "users",
    "mfa_devices",
    "recovery_codes",
    "password_history",
    # Access
    "roles",
    "permissions",
    "role_permissions",
    "user_roles",
    # Organisation
    "faculties",
    "departments",
    "programmes",
    "academic_terms",
    # Courses
    "courses",
    "course_offerings",
    "course_staff",
    "enrolments",
    # Content
    "course_modules",
    "materials",
    "stored_files",
    # Assessment
    "assignments",
    "submissions",
    "quizzes",
    "quiz_questions",
    "quiz_attempts",
    "grades",
    "grade_changes",
    # Communication
    "announcements",
    "forum_threads",
    "forum_posts",
    "messages",
    "attendance_records",
    "advising_links",
    # Audit
    "audit_log",
    "security_events",
    # Privacy
    "consents",
    "data_subject_requests",
}

# Added beyond the proposal (recorded as a deviation in the report): the personal-data breach
# register required by UK GDPR Art. 33(5) and the report template (72-hour notification).
ADDED_TABLES = {"personal_data_breaches", "exam_sessions"}

SOFT_DELETE_TABLES = {
    "enrolments",
    "assignments",
    "submissions",
    "quizzes",
    "quiz_attempts",
    "grades",
    "attendance_records",
}


def _app_tables() -> set[str]:
    with connection.cursor() as c:
        c.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
            # Framework tables (Django itself, contrib.auth, django-axes) are not part of the 36.
            "AND tablename NOT LIKE 'django\\_%' AND tablename NOT LIKE 'auth\\_%' "
            "AND tablename NOT LIKE 'axes\\_%'"
        )
        return {r[0] for r in c.fetchall()}


def _columns(table: str) -> dict[str, str]:
    with connection.cursor() as c:
        c.execute(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s",
            [table],
        )
        return dict(c.fetchall())


def test_the_36_proposal_tables_plus_the_breach_register_exist():
    assert len(PROPOSAL_TABLES) == 36
    assert _app_tables() == PROPOSAL_TABLES | ADDED_TABLES


@pytest.mark.parametrize("table", sorted((PROPOSAL_TABLES | ADDED_TABLES) - {"audit_log"}))
def test_uuid_primary_key_and_timestamps(table):
    cols = _columns(table)
    assert cols["id"] == "uuid", f"{table}.id must be a random UUID"
    assert "created_at" in cols and "updated_at" in cols


def test_audit_log_matches_proposal_ddl():
    cols = _columns("audit_log")
    assert cols["id"] == "bigint"
    assert cols["occurred_at"] == "timestamp with time zone"
    assert cols["actor_id"] == "uuid" and cols["object_id"] == "uuid"
    assert cols["ip_address"] == "inet"
    assert cols["details"] == "jsonb"
    assert {"action", "outcome", "prev_hash", "row_hash"} <= cols.keys()


@pytest.mark.parametrize("table", sorted(SOFT_DELETE_TABLES))
def test_academic_records_have_soft_delete(table):
    assert "deleted_at" in _columns(table)


def test_users_columns_follow_section_3():
    cols = _columns("users")
    for col in (
        "university_id",
        "email",
        "password_hash",
        "name",
        "national_id",
        "phone",
        "mfa_enabled",
        "failed_logins",
        "locked_until",
        "last_login_at",
    ):
        assert col in cols, col
    assert "password" not in cols and "last_login" not in cols
