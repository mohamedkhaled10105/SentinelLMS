"""Phase 12: quarterly access review by Heads of Department (proposal 5.6)."""

import pytest
from django.test import Client

from accounts.tests.helpers import get, login, post
from audit.models import AuditLog
from rbac import catalogue, review
from rbac.models import UserRole
from rbac.tests.helpers import person, world

pytestmark = pytest.mark.django_db
_sessions: dict = {}


@pytest.fixture(autouse=True)
def _reset():
    _sessions.clear()


def signed_in(user):
    if user.pk not in _sessions:
        c = Client()
        login(c, user)
        _sessions[user.pk] = c
    return _sessions[user.pk]


@pytest.fixture
def dept():
    w = world()
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    lect = person("lecturer", catalogue.OFFERING, w.cs_offering.pk)
    ta = person("ta", catalogue.OFFERING, w.cs_offering.pk)
    other = person("lecturer", catalogue.OFFERING, w.acc_offering.pk)  # another department
    return w, hod, lect, ta, other


def _grant(user):
    return UserRole.objects.get(user=user, revoked_at__isnull=True, role__code__in=review.REVIEWED_ROLES)


def test_hod_sees_only_their_departments_teaching_grants(dept):
    w, hod, lect, ta, other = dept
    page = get(signed_in(hod), "/access/access-review/").content
    assert lect.university_id.encode() in page and ta.university_id.encode() in page
    assert other.university_id.encode() not in page
    for who in (lect, person("registrar"), person("student")):
        assert get(signed_in(who), "/access/access-review/").status_code == 403


def test_review_must_confirm_or_revoke_every_grant_before_completing(dept):
    w, hod, lect, ta, _ = dept
    c = signed_in(hod)
    assert review.due(w.cs)
    post(c, "/access/access-review/", {"action": "complete"})
    assert not AuditLog.objects.filter(action="access.review_complete").exists()
    post(c, "/access/access-review/", {"action": "confirm", "grant": _grant(lect).pk})
    post(c, "/access/access-review/", {"action": "revoke", "grant": _grant(ta).pk, "reason": ""})
    assert UserRole.objects.filter(user=ta, revoked_at__isnull=True).exists()  # a reason is required
    post(
        c, "/access/access-review/", {"action": "revoke", "grant": _grant(ta).pk, "reason": "left the module"}
    )
    assert not UserRole.objects.filter(user=ta, revoked_at__isnull=True, role__code="ta").exists()
    post(c, "/access/access-review/", {"action": "complete"})
    done = AuditLog.objects.get(action="access.review_complete")
    assert done.details == {"grants": 1} and not review.due(w.cs)
    assert AuditLog.objects.filter(action="access.review_confirm").count() == 1


def test_hod_cannot_review_a_grant_from_another_department(dept):
    w, hod, *_, other = dept
    r = post(
        signed_in(hod),
        "/access/access-review/",
        {"action": "revoke", "grant": _grant(other).pk, "reason": "x"},
    )
    assert r.status_code == 403
    assert UserRole.objects.filter(user=other, revoked_at__isnull=True).exists()
