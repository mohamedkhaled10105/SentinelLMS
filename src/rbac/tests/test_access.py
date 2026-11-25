"""Phase 3: scoped RBAC (proposal Section 2). Every row of the permission matrix (2.4) and every
"cannot do" of the role catalogue (2.2) that applies to existing data is checked here."""

import pytest
from django.utils import timezone

from accounts.models import User
from audit.models import SecurityEvent
from rbac import access, catalogue
from rbac.access import INSTITUTION, Target, has_perm
from rbac.models import Permission, Role, RolePermission, UserRole
from rbac.tests.helpers import acknowledge_awareness, enrol, person, world

pytestmark = pytest.mark.django_db


# --------------------------------------------------------------------------- the catalogue
def test_there_are_exactly_the_15_proposal_roles_in_the_database():
    assert Role.objects.count() == 15
    assert set(Role.objects.values_list("code", flat=True)) == set(catalogue.ROLE_BY_CODE)
    assert Permission.objects.count() == len(catalogue.PERMISSIONS)


def test_every_role_permission_exists_and_db_matches_catalogue():
    for r in catalogue.ROLES:
        assert set(r.permissions) <= set(catalogue.PERMISSIONS), r.code
        db = set(
            RolePermission.objects.filter(role__code=r.code).values_list("permission__codename", flat=True)
        )
        assert db == set(r.permissions), r.code


def test_mfa_required_and_idle_timeouts():
    assert not Role.objects.filter(requires_mfa=False).exists()
    assert set(Role.objects.filter(session_idle_minutes=60).values_list("code", flat=True)) == {"student"}
    assert Role.objects.exclude(code="student").filter(session_idle_minutes=30).count() == 14


# --------------------------------------------------------------------------- permission matrix (2.4)
@pytest.fixture
def w():
    return world()


def test_lecturer_is_limited_to_their_own_offering(w):
    lec = person("lecturer", catalogue.OFFERING, w.cs_offering.pk)
    for perm in (
        "material.create",
        "material.delete",
        "assessment.manage",
        "grade.release",
        "attendance.record",
    ):
        assert has_perm(lec, perm, w.cs_offering), perm
        assert not has_perm(lec, perm, w.cs_offering_2), perm  # "cannot access other offerings"
    assert not has_perm(lec, "grade_change.approve", w.cs_offering)  # cannot change grades after lock


def test_ta_drafts_but_cannot_release_or_edit_assessments(w):
    ta = person("ta", catalogue.OFFERING, w.cs_offering.pk)
    assert has_perm(ta, "grade.draft", w.cs_offering)
    assert has_perm(ta, "material.create", w.cs_offering)
    assert not has_perm(ta, "grade.release", w.cs_offering)  # separation of duties
    assert not has_perm(ta, "assessment.manage", w.cs_offering)
    assert not has_perm(ta, "material.delete", w.cs_offering)


def test_head_of_department_has_nothing_outside_their_department(w):
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    assert has_perm(hod, "offering.create", w.cs_offering)
    assert has_perm(hod, "grade_sheet.approve", w.cs_offering_2)
    assert not has_perm(hod, "offering.create", w.acc_offering)  # the proposal's own example
    assert not has_perm(hod, "grade.read", w.acc_offering)
    assert not has_perm(hod, "grade_change.approve", w.cs_offering)  # cannot change locked grades
    assert not has_perm(hod, "material.create", w.cs_offering)


def test_dean_acts_only_within_their_faculty(w):
    dean = person("dean", catalogue.FACULTY, w.eng.pk)
    assert has_perm(dean, "report.faculty", w.eng)
    assert has_perm(dean, "role.appoint_hod", w.cs)
    assert not has_perm(dean, "report.faculty", w.bus)
    assert not has_perm(dean, "role.appoint_hod", w.acc)
    assert not has_perm(dean, "grade.draft", w.cs_offering)


def test_registrar_approves_post_lock_changes_but_not_content_or_staff_roles(w):
    reg = person("registrar")
    assert has_perm(reg, "grade_change.approve", w.cs_offering)
    assert has_perm(reg, "enrolment.manage", w.acc_offering)
    assert not has_perm(reg, "material.create", w.cs_offering)
    assert not has_perm(reg, "role.assign_staff", INSTITUTION)


@pytest.mark.parametrize(
    "perm", ["grade.read", "grade.draft", "submission.read", "material.read", "audit.read"]
)
def test_system_administrator_cannot_see_academic_records_or_logs(w, perm):
    admin = person("sysadmin")
    assert not has_perm(admin, perm, w.cs_offering)
    assert has_perm(admin, "role.assign_staff", INSTITUTION)


def test_security_officer_reads_logs_but_cannot_assign_roles_or_touch_academics(w):
    so = person("security_officer")
    assert has_perm(so, "audit.read", INSTITUTION) and has_perm(so, "account.lock", INSTITUTION)
    assert not has_perm(so, "role.assign_staff", INSTITUTION)
    assert not has_perm(so, "grade.read", w.cs_offering)


@pytest.mark.parametrize(
    ("role", "allowed", "denied"),
    [
        ("helpdesk", "account.reset_mfa", "grade.read"),
        ("dpo", "privacy.handle_requests", "grade.draft"),
        ("executive", "report.aggregate", "grade.read"),
        ("qa_officer", "qa.read_anonymised_results", "grade.read"),
        ("exams_officer", "grade_sheet.lock", "grade.draft"),
        ("staff", "profile.manage_own", "grade.read"),
    ],
)
def test_institution_roles_do_their_job_and_nothing_more(w, role, allowed, denied):
    user = person(role)
    target = Target(student_id=user.pk) if role == "staff" else INSTITUTION
    assert has_perm(user, allowed, target)
    assert not has_perm(user, denied, w.cs_offering)


def test_advisor_sees_only_their_advisees(w):
    a, b = person("student"), person("student")
    advisor = person("advisor", catalogue.STUDENT, a.pk)
    assert has_perm(advisor, "grade.read", Target(student_id=a.pk))
    assert not has_perm(advisor, "grade.read", Target(student_id=b.pk))
    assert not has_perm(advisor, "grade.draft", Target(student_id=a.pk))
    enrol(a, w.cs_offering)
    assert not has_perm(advisor, "grade.read", w.cs_offering)  # not the whole class's grades


def test_student_sees_enrolled_offerings_and_only_their_own_records(w):
    me, other = person("student"), person("student")
    enrol(me, w.cs_offering)
    assert has_perm(me, "material.read", w.cs_offering)
    assert not has_perm(me, "material.read", w.cs_offering_2)  # not enrolled
    assert has_perm(me, "grade.read_own", Target(offering_id=w.cs_offering.pk, student_id=me.pk))
    assert not has_perm(me, "grade.read_own", Target(offering_id=w.cs_offering.pk, student_id=other.pk))
    assert not has_perm(me, "grade.read", w.cs_offering)  # never draft grades
    assert not has_perm(me, "submission.read", w.cs_offering)


def test_offering_filter_scopes_querysets(w):
    from courses.models import CourseOffering

    def visible(user, perm):
        return set(CourseOffering.objects.filter(access.offering_filter(user, perm)))

    lec = person("lecturer", catalogue.OFFERING, w.cs_offering.pk)
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    stu = person("student")
    enrol(stu, w.acc_offering)
    assert visible(lec, "material.read") == {w.cs_offering}
    assert visible(hod, "offering.read") == {w.cs_offering, w.cs_offering_2}
    assert visible(stu, "material.read") == {w.acc_offering}
    assert visible(person("sysadmin"), "material.read") == set()


# --------------------------------------------------------------------------- when a grant counts
def test_revoked_and_expired_grants_give_nothing():
    user = person("registrar")
    assert has_perm(user, "enrolment.manage", INSTITUTION)
    UserRole.objects.filter(user=user).update(revoked_at=timezone.now())
    access.forget_grants(user)
    assert not has_perm(user, "enrolment.manage", INSTITUTION)
    user2 = person("registrar")
    hour = timezone.timedelta(hours=1)  # granted 2 h ago, expired 1 h ago (the DB refuses expiry < grant)
    UserRole.objects.filter(user=user2).update(
        created_at=timezone.now() - 2 * hour, expires_at=timezone.now() - hour
    )
    assert not has_perm(User.objects.get(pk=user2.pk), "enrolment.manage", INSTITUTION)


def test_staff_roles_stay_inactive_until_the_awareness_page_is_acknowledged():
    user = person("registrar", aware=False)
    assert not has_perm(user, "enrolment.manage", INSTITUTION)
    acknowledge_awareness(user)
    access.forget_grants(user)
    assert has_perm(user, "enrolment.manage", INSTITUTION)


def test_roles_stay_inactive_without_mfa():
    user = person("registrar", mfa_device=False)
    assert not has_perm(User.objects.get(pk=user.pk), "enrolment.manage", INSTITUTION)


def test_deactivated_user_has_no_permissions():
    user = person("registrar")
    User.objects.filter(pk=user.pk).update(is_active=False)
    assert not has_perm(User.objects.get(pk=user.pk), "enrolment.manage", INSTITUTION)


# --------------------------------------------------------------------------- who may grant what
@pytest.fixture
def grant_role():
    from rbac.services import grant_role as g

    return g


def test_assignment_rules(w, grant_role):
    from django.core.exceptions import PermissionDenied

    from rbac.services import ScopeRef

    admin, reg = person("sysadmin"), person("registrar")
    hod = person("head_of_department", catalogue.DEPARTMENT, w.cs.pk)
    dean = person("dean", catalogue.FACULTY, w.eng.pk)
    target = person()
    off = ScopeRef(catalogue.OFFERING, w.cs_offering.pk)
    grant_role(actor=admin, user=target, role_code="lecturer", scope=off, reason="new hire")
    grant_role(actor=hod, user=target, role_code="ta", scope=off, reason="lab support")
    grant_role(
        actor=reg,
        user=target,
        role_code="student",
        scope=ScopeRef(catalogue.STUDENT, target.pk),
        reason="admitted",
    )
    grant_role(
        actor=dean,
        user=target,
        role_code="head_of_department",
        scope=ScopeRef(catalogue.DEPARTMENT, w.cs.pk),
        reason="appointed",
    )
    denied = [
        (admin, "student", ScopeRef(catalogue.STUDENT, target.pk)),  # students are the Registrar's job
        (reg, "lecturer", off),  # Registrar cannot assign staff roles
        (hod, "lecturer", ScopeRef(catalogue.OFFERING, w.acc_offering.pk)),  # outside their department
        (dean, "head_of_department", ScopeRef(catalogue.DEPARTMENT, w.acc.pk)),  # outside their faculty
        (hod, "registrar", ScopeRef(catalogue.GLOBAL)),
    ]
    for actor, role, scope in denied:
        with pytest.raises(PermissionDenied):
            grant_role(actor=actor, user=target, role_code=role, scope=scope, reason="x")


def test_nobody_grants_themselves_a_role(grant_role):
    from django.core.exceptions import PermissionDenied

    from rbac.services import ScopeRef

    admin = person("sysadmin")
    with pytest.raises(PermissionDenied):
        grant_role(
            actor=admin, user=admin, role_code="security_officer", scope=ScopeRef("global"), reason="x"
        )


def test_role_scope_must_fit_the_role(w, grant_role):
    from django.core.exceptions import ValidationError

    from rbac.services import ScopeRef

    with pytest.raises(ValidationError):
        grant_role(
            actor=person("sysadmin"),
            user=person(),
            role_code="lecturer",
            scope=ScopeRef("global"),
            reason="x",
        )


def test_privileged_grant_is_audited_alerted_and_raises_a_security_event(
    grant_role, django_capture_on_commit_callbacks
):
    from django.core import mail

    from audit.models import AuditLog
    from rbac.services import ScopeRef

    admin, target = person("sysadmin"), person()
    with django_capture_on_commit_callbacks(execute=True):
        grant_role(
            actor=admin, user=target, role_code="helpdesk", scope=ScopeRef("global"), reason="new hire"
        )
    assert AuditLog.objects.filter(action="role.grant", actor_id=admin.pk, object_id=target.pk).exists()
    assert SecurityEvent.objects.filter(event_type="privileged_role_granted", user=target).exists()
    assert any("privileged role" in m.body for m in mail.outbox)


def test_revocation_takes_effect_and_is_audited(grant_role):
    from audit.models import AuditLog
    from rbac.services import ScopeRef, revoke_role

    admin, target = person("sysadmin"), person()
    acknowledge_awareness(target)
    g = grant_role(actor=admin, user=target, role_code="registrar", scope=ScopeRef("global"), reason="cover")
    assert has_perm(User.objects.get(pk=target.pk), "enrolment.manage", INSTITUTION)
    revoke_role(actor=admin, grant=g, reason="cover ended")
    assert not has_perm(User.objects.get(pk=target.pk), "enrolment.manage", INSTITUTION)
    assert AuditLog.objects.filter(action="role.revoke", object_id=target.pk).exists()
