"""Phase 3: role management pages, helpdesk and security consoles, awareness page, admin."""

import pytest
from django.contrib import admin
from django.test import Client

from accounts.models import User
from accounts.tests.helpers import get, login, post
from audit.models import AuditLog, SecurityEvent
from rbac import catalogue
from rbac.models import UserRole
from rbac.tests.helpers import person, world

pytestmark = pytest.mark.django_db


def signed_in(user, step=0):
    c = Client()
    login(c, user, step_offset=step)
    return c


# --------------------------------------------------------------------------- default deny
@pytest.mark.parametrize("url", ["/access/roles/", "/access/helpdesk/", "/access/security/"])
def test_a_student_is_refused_and_the_refusal_is_logged(url):
    c = signed_in(person("student"))
    r = get(c, url)
    assert r.status_code == 403 and b"Access denied" in r.content
    assert SecurityEvent.objects.filter(event_type="permission_denied").exists()


def test_anonymous_users_are_sent_to_login():
    assert get(Client(), "/access/roles/")["Location"].startswith("/accounts/login/")


def test_sysadmin_cannot_open_the_security_console():
    assert get(signed_in(person("sysadmin")), "/access/security/").status_code == 403


# --------------------------------------------------------------------------- role management page
def test_sysadmin_grants_and_revokes_through_the_page():
    w = world()
    admin_c = signed_in(person("sysadmin"))
    target = person()
    r = post(
        admin_c,
        "/access/roles/grant/",
        {
            "university_id": target.university_id,
            "role": "lecturer",
            "scope_type": "offering",
            "scope_ref": str(w.cs_offering.pk),
            "reason": "Teaches KH6000CMD",
        },
    )
    assert r.status_code == 302
    grant = UserRole.objects.get(user=target, role__code="lecturer")
    assert grant.scope_id == w.cs_offering.pk
    post(admin_c, f"/access/roles/{grant.pk}/revoke/", {"reason": "Left the module"})
    grant.refresh_from_db()
    assert grant.revoked_at is not None


def test_head_of_department_cannot_assign_outside_their_department_via_the_page():
    w = world()
    hod_c = signed_in(person("head_of_department", catalogue.DEPARTMENT, w.cs.pk))
    target = person()
    r = post(
        hod_c,
        "/access/roles/grant/",
        {
            "university_id": target.university_id,
            "role": "lecturer",
            "scope_type": "offering",
            "scope_ref": str(w.acc_offering.pk),
            "reason": "x",
        },
    )
    assert r.status_code == 403
    assert not UserRole.objects.filter(user=target).exists()


def test_my_roles_explains_inactive_staff_roles():
    user = person("registrar", aware=False)
    r = get(signed_in(user), "/access/my-roles/")
    assert b"security-awareness page" in r.content


def test_awareness_page_activates_staff_roles():
    user = person("registrar", aware=False)
    c = signed_in(user)
    assert get(c, "/access/helpdesk/").status_code == 403
    post(c, "/access/awareness/", {"confirm": "on"})
    assert AuditLog.objects.filter(action="security.awareness_acknowledged", actor_id=user.pk).exists()
    assert b"Active" in get(c, "/access/my-roles/").content


# --------------------------------------------------------------------------- helpdesk console
def test_helpdesk_unlocks_without_seeing_any_academic_data():
    victim = person()
    for _ in range(5):
        post(Client(), "/accounts/login/", {"username": victim.university_id, "password": "bad-guess-1234"})
    hd = signed_in(person("helpdesk"))
    page = get(hd, f"/access/helpdesk/?university_id={victim.university_id}")
    assert b"<strong>locked</strong>" in page.content
    assert b"Grades:" not in page.content and b"Submissions:" not in page.content  # status only, no records
    post(
        hd,
        "/access/helpdesk/",
        {"university_id": victim.university_id, "action": "unlock", "reason": "Called in"},
    )
    assert User.objects.get(pk=victim.pk).locked_until is None
    assert AuditLog.objects.filter(action="account.unlock", object_id=victim.pk).exists()


def test_mfa_reset_requires_an_identity_check():
    victim = person()
    hd = signed_in(person("helpdesk"))
    data = {"university_id": victim.university_id, "action": "reset_mfa", "reason": "Lost phone"}
    post(hd, "/access/helpdesk/", data)  # no identity_checked
    assert User.objects.get(pk=victim.pk).mfa_enabled
    post(hd, "/access/helpdesk/", {**data, "identity_checked": "on"})
    assert not User.objects.get(pk=victim.pk).mfa_enabled
    assert AuditLog.objects.filter(action="account.mfa_reset", object_id=victim.pk).exists()


# --------------------------------------------------------------------------- security console
def test_security_officer_sees_events_and_the_audit_log_and_can_lock():
    victim = person()
    so = signed_in(person("security_officer"))
    page = get(so, "/access/security/")
    assert page.status_code == 200 and b"Audit log" in page.content
    post(
        so,
        "/access/security/action/",
        {"university_id": victim.university_id, "action": "lock", "reason": "Suspicious activity"},
    )
    assert User.objects.get(pk=victim.pk).locked_until is not None
    assert AuditLog.objects.filter(action="account.lock", object_id=victim.pk).exists()


# --------------------------------------------------------------------------- Django admin
def test_admin_has_no_login_of_its_own():
    from django.conf import settings

    r = Client().get("/" + settings.ADMIN_URL, secure=True, follow=True)
    assert "/accounts/login/" in r.redirect_chain[-1][0]  # ends at the SentinelLMS login, with MFA


def test_admin_is_for_system_administrators_only():
    from django.conf import settings

    url = "/" + settings.ADMIN_URL
    assert get(signed_in(person("sysadmin")), url).status_code == 200
    lecturer = signed_in(person("lecturer", catalogue.OFFERING, world().cs_offering.pk))
    assert lecturer.get(url, secure=True, follow=True).status_code == 403


def test_admin_exposes_no_academic_records():
    apps = {model._meta.app_label for model in admin.site._registry}
    assert apps <= {"organisation"}
