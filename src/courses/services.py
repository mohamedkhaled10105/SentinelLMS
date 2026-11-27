"""Course administration (proposal Section 2.2): offerings, course approval, enrolments and the
teaching-staff list. Callers check permissions first; every change here is audited."""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from audit import services as audit
from rbac import catalogue

from .models import Course, CourseOffering, CourseStaff, Enrolment

TEACHING_ROLES = {"lecturer": CourseStaff.StaffRole.LECTURER, "ta": CourseStaff.StaffRole.TA}


# --------------------------------------------------------------------------- teaching staff
def sync_course_staff(user) -> None:
    """Make course_staff match the user's live Lecturer/TA grants for offerings, so the staff list
    can never say someone teaches a course their roles do not allow (and vice versa)."""
    from rbac.models import UserRole

    wanted: dict = {}
    for grant in UserRole.objects.filter(
        user=user,
        revoked_at__isnull=True,
        scope_type=catalogue.OFFERING,
        role__code__in=TEACHING_ROLES,
    ).select_related("role"):
        if grant.expires_at and grant.expires_at <= timezone.now():
            continue
        role = TEACHING_ROLES[grant.role.code]
        # Lecturer wins if someone holds both roles on the same offering.
        if wanted.get(grant.scope_id) != CourseStaff.StaffRole.LECTURER:
            wanted[grant.scope_id] = role
    CourseStaff.objects.filter(user=user).exclude(offering_id__in=wanted).delete()
    for offering_id, role in wanted.items():
        CourseStaff.objects.update_or_create(
            user=user, offering_id=offering_id, defaults={"staff_role": role}
        )


# --------------------------------------------------------------------------- courses and offerings
def propose_course(*, actor, department, code: str, title: str, credits: int, description: str, request=None):
    if Course.objects.filter(code__iexact=code).exists():
        raise ValidationError("A course with this code already exists.")
    course = Course.objects.create(
        department=department,
        code=code.upper(),
        title=title,
        credits=credits,
        description=description,
        status=Course.Status.DRAFT,
    )
    audit.record("course.propose", actor=actor, obj=course, request=request, details={"code": course.code})
    return course


def approve_course(*, actor, course: Course, request=None) -> None:
    if course.status != Course.Status.DRAFT:
        raise ValidationError("Only draft courses can be approved.")
    course.status = Course.Status.ACTIVE
    course.save(update_fields=["status", "updated_at"])
    audit.record("course.approve", actor=actor, obj=course, request=request, details={"code": course.code})


def create_offering(*, actor, course: Course, term, section: str, request=None) -> CourseOffering:
    if course.status != Course.Status.ACTIVE:
        raise ValidationError("Offerings can only be created for approved (active) courses.")
    try:
        with transaction.atomic():
            offering = CourseOffering.objects.create(course=course, term=term, section=section.upper())
    except IntegrityError:
        raise ValidationError("That section already exists for this term.") from None
    audit.record(
        "offering.create",
        actor=actor,
        obj=offering,
        request=request,
        details={"course": course.code, "term": term.code, "section": offering.section},
    )
    return offering


# --------------------------------------------------------------------------- enrolments
def enrol(*, actor, offering: CourseOffering, student, request=None) -> Enrolment:
    if not student.user_roles.filter(role__code="student", revoked_at__isnull=True).exists():
        raise ValidationError("Only accounts with the Student role can be enrolled.")
    enrolment = Enrolment.objects.filter(offering=offering, student=student).first()
    if enrolment is not None and enrolment.status == Enrolment.Status.ENROLLED:
        raise ValidationError("This student is already enrolled.")
    if enrolment is None:
        enrolment = Enrolment.objects.create(offering=offering, student=student)
    else:
        enrolment.status = Enrolment.Status.ENROLLED
        enrolment.save(update_fields=["status", "updated_at"])
    audit.record(
        "enrolment.create",
        actor=actor,
        obj=enrolment,
        request=request,
        details={"offering": str(offering.pk), "student": student.university_id},
    )
    return enrolment


def withdraw(*, actor, enrolment: Enrolment, reason: str, request=None) -> None:
    if enrolment.status != Enrolment.Status.ENROLLED:
        raise ValidationError("This student is not currently enrolled.")
    enrolment.status = Enrolment.Status.WITHDRAWN
    enrolment.save(update_fields=["status", "updated_at"])
    audit.record(
        "enrolment.withdraw",
        actor=actor,
        obj=enrolment,
        request=request,
        details={
            "offering": str(enrolment.offering_id),
            "student": enrolment.student.university_id,
            "reason": reason,
        },
    )
