"""Phase 1: soft delete and database-level integrity rules (defence in depth: the database
refuses bad data even if a view has a bug)."""

from datetime import date
from decimal import Decimal

import pytest
from django.db import IntegrityError, transaction
from django.utils import timezone

from accounts.models import User
from assessments.models import Grade, GradeChange
from content.models import StoredFile
from core.tests import factories
from courses.models import Enrolment
from organisation.models import AcademicTerm
from rbac.models import Role, UserRole

pytestmark = pytest.mark.django_db


def rejected(fn):
    with pytest.raises(IntegrityError), transaction.atomic():
        fn()


# --------------------------------------------------------------------------- soft delete
def test_delete_hides_but_keeps_the_record():
    e = factories.enrolment()
    e.delete()
    assert not Enrolment.objects.filter(pk=e.pk).exists()
    kept = Enrolment.all_objects.get(pk=e.pk)
    assert kept.is_deleted and kept.deleted_at is not None


def test_bulk_delete_is_also_soft():
    e1, e2 = factories.enrolment(), factories.enrolment()
    Enrolment.objects.filter(pk__in=[e1.pk, e2.pk]).delete()
    assert Enrolment.all_objects.filter(pk__in=[e1.pk, e2.pk], deleted_at__isnull=False).count() == 2


def test_restore_and_hard_delete():
    e = factories.enrolment()
    e.delete()
    Enrolment.all_objects.get(pk=e.pk).restore()
    assert Enrolment.objects.filter(pk=e.pk).exists()
    Enrolment.objects.get(pk=e.pk).hard_delete()
    assert not Enrolment.all_objects.filter(pk=e.pk).exists()


# --------------------------------------------------------------------------- constraints
def test_one_enrolment_per_student_per_offering():
    e = factories.enrolment()
    rejected(lambda: Enrolment.objects.create(offering=e.offering, student=e.student))
    e.delete()  # after a soft delete the student may enrol again
    Enrolment.objects.create(offering=e.offering, student=e.student)


def test_negative_score_rejected():
    rejected(lambda: factories.grade(score=Decimal("-1")))


def test_grade_must_be_for_exactly_one_item():
    rejected(lambda: factories.grade(assignment=None))


def test_released_grade_must_record_who_released_it():
    rejected(lambda: factories.grade(status=Grade.Status.RELEASED))
    releaser = factories.user()
    factories.grade(status=Grade.Status.RELEASED, released_by=releaser, released_at=timezone.now())


def test_grade_change_cannot_be_self_approved():
    g = factories.grade()
    u = factories.user()
    rejected(
        lambda: GradeChange.objects.create(
            grade=g, old_score=70, new_score=75, reason="re-mark", requested_by=u, approved_by=u
        )
    )
    rejected(
        lambda: GradeChange.objects.create(grade=g, old_score=70, new_score=75, reason="", requested_by=u)
    )


def test_term_must_end_after_it_starts_and_only_one_is_current():
    rejected(
        lambda: AcademicTerm.objects.create(
            code="BAD", name="bad", start_date=date(2026, 9, 1), end_date=date(2026, 8, 1)
        )
    )
    AcademicTerm.objects.create(
        code="A", name="a", start_date=date(2026, 1, 1), end_date=date(2026, 5, 1), is_current=True
    )
    rejected(
        lambda: AcademicTerm.objects.create(
            code="B", name="b", start_date=date(2026, 6, 1), end_date=date(2026, 8, 1), is_current=True
        )
    )


def test_scoped_role_needs_a_scope_and_global_role_must_not_have_one():
    u = factories.user()
    role = Role.objects.create(code="hod", name="Head of Department")
    rejected(lambda: UserRole.objects.create(user=u, role=role, scope_type="department"))
    rejected(lambda: UserRole.objects.create(user=u, role=role, scope_type="global", scope_id=u.pk))
    UserRole.objects.create(user=u, role=role, scope_type="department", scope_id=factories.department().pk)


def test_only_one_live_grant_per_role_and_scope():
    u = factories.user()
    role = Role.objects.create(code="registrar", name="Registrar")
    UserRole.objects.create(user=u, role=role)
    rejected(lambda: UserRole.objects.create(user=u, role=role))  # global: NULL scope_id treated as equal


def test_privileged_role_must_require_mfa():
    rejected(lambda: Role.objects.create(code="sysadmin", name="System Administrator", is_privileged=True))


def test_upload_size_and_hash_format_enforced():
    good = {
        "storage_name": "a" * 40,
        "original_name": "x.pdf",
        "mime_type": "application/pdf",
        "size_bytes": 1024,
        "sha256": "0" * 64,
    }
    rejected(lambda: StoredFile.objects.create(**{**good, "size_bytes": 26 * 1024 * 1024}))
    rejected(lambda: StoredFile.objects.create(**{**good, "storage_name": "../../etc/passwd"}))
    rejected(lambda: StoredFile.objects.create(**{**good, "sha256": "not-a-hash"}))
    StoredFile.objects.create(**good)


def test_email_unique_ignoring_case():
    u = factories.user()
    rejected(lambda: User.objects.create_user("X999999", u.email.upper(), "a-long-test-password", name="x"))
