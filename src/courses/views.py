"""Course pages (proposal Section 2.4). Every view checks the permission against the object's
scope on the server; refusals raise PermissionDenied, which rbac.middleware logs."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from content import services as content
from organisation.models import Department
from rbac import access, catalogue

from . import services
from .forms import CourseProposalForm, EnrolForm, OfferingForm, WithdrawForm
from .models import Course, CourseOffering, Enrolment


def _offering(pk) -> CourseOffering:
    return get_object_or_404(CourseOffering.objects.select_related("course__department", "term"), pk=pk)


def _department_scope(user, perm):
    """Departments (and their faculties) where the user holds `perm` through a department, faculty
    or global grant."""
    q = Department.objects.none()
    for g in access.active_grants(user):
        if perm not in g.perms:
            continue
        if g.scope_type == catalogue.GLOBAL:
            return Department.objects.all()
        if g.scope_type == catalogue.FACULTY:
            q = q | Department.objects.filter(faculty_id=g.scope_id)
        elif g.scope_type == catalogue.DEPARTMENT:
            q = q | Department.objects.filter(pk=g.scope_id)
    return q.distinct()


# --------------------------------------------------------------------------- my courses
@never_cache
@login_required
@require_GET
def my_courses(request):
    offerings = (
        CourseOffering.objects.filter(access.offering_filter(request.user, "offering.read"))
        .select_related("course", "term")
        .order_by("-term__start_date", "course__code", "section")
    )
    return render(
        request,
        "courses/my_courses.html",
        {
            "offerings": offerings,
            "can_admin": any(
                access.has_any(request.user, p)
                for p in ("course.propose", "course.approve", "offering.create")
            ),
        },
    )


@never_cache
@login_required
@require_GET
def offering_detail(request, pk):
    offering = _offering(pk)
    access.require(request, "offering.read", offering)
    can_read_materials = access.has_perm(request.user, "material.read", offering)
    user = request.user
    can_read_assessments = access.has_perm(user, "assessment.read", offering)
    can_read_announcements = access.has_perm(user, "announcement.read", offering)
    return render(
        request,
        "courses/offering.html",
        {
            "offering": offering,
            "modules": content.visible_modules(user, offering) if can_read_materials else [],
            "can_read_materials": can_read_materials,
            "can_create": access.has_perm(user, "material.create", offering),
            "can_update": access.has_perm(user, "material.update", offering),
            "can_delete": access.has_perm(user, "material.delete", offering),
            "can_see_enrolments": access.has_perm(user, "enrolment.read", offering),
            "staff": offering.staff.select_related("user").order_by("staff_role", "user__name"),
            "now": timezone.now(),
            "can_read_assessments": can_read_assessments,
            "can_manage_assessments": access.has_perm(user, "assessment.manage", offering),
            "assignments": offering.assignments.order_by("due_at") if can_read_assessments else [],
            "quizzes": offering.quizzes.order_by("opens_at") if can_read_assessments else [],
            "can_read_announcements": can_read_announcements,
            "latest_announcements": (
                offering.announcements.filter(is_hidden=False)[:3] if can_read_announcements else []
            ),
            "can_use_forum": access.has_perm(user, "forum.post", offering),
            "can_read_attendance": access.has_perm(user, "attendance.read", offering),
        },
    )


# --------------------------------------------------------------------------- course administration
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def course_admin(request):
    user = request.user
    propose_depts = _department_scope(user, "course.propose")
    offering_depts = _department_scope(user, "offering.create")
    can_approve = access.has_any(user, "course.approve")
    if not (propose_depts.exists() or offering_depts.exists() or can_approve):
        raise PermissionDenied("course.admin")

    proposal_form = CourseProposalForm(departments=propose_depts)
    offering_form = OfferingForm(
        courses=Course.objects.filter(department__in=offering_depts, status="active")
    )
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "propose":
            proposal_form = CourseProposalForm(request.POST, departments=propose_depts)
            if proposal_form.is_valid():
                d = proposal_form.cleaned_data
                access.require(request, "course.propose", d["department"])
                try:
                    course = services.propose_course(
                        actor=user,
                        department=d["department"],
                        code=d["code"],
                        title=d["title"],
                        credits=d["credits"],
                        description=d["description"],
                        request=request,
                    )
                except ValidationError as exc:
                    proposal_form.add_error("code", exc)
                else:
                    messages.success(
                        request, f"{course.code} proposed. The Dean must approve it before it can run."
                    )
                    return redirect("courses:admin")
        elif action == "offering":
            offering_form = OfferingForm(
                request.POST, courses=Course.objects.filter(department__in=offering_depts, status="active")
            )
            if offering_form.is_valid():
                d = offering_form.cleaned_data
                access.require(request, "offering.create", d["course"])
                try:
                    offering = services.create_offering(
                        actor=user, course=d["course"], term=d["term"], section=d["section"], request=request
                    )
                except ValidationError as exc:
                    offering_form.add_error(None, exc)
                else:
                    messages.success(
                        request,
                        f"Offering {offering.course.code} {offering.term.code} {offering.section} created.",
                    )
                    return redirect("courses:detail", pk=offering.pk)
        else:
            raise PermissionDenied("course.admin")

    drafts = Course.objects.filter(status=Course.Status.DRAFT).select_related("department__faculty")
    visible_drafts = [
        c for c in drafts if access.has_perm(user, "course.approve", c) or c.department in propose_depts
    ]
    return render(
        request,
        "courses/admin.html",
        {
            "proposal_form": proposal_form if propose_depts.exists() else None,
            "offering_form": offering_form if offering_depts.exists() else None,
            "drafts": [(c, access.has_perm(user, "course.approve", c)) for c in visible_drafts],
        },
    )


@login_required
@require_POST
def approve_course(request, pk):
    course = get_object_or_404(Course.objects.select_related("department"), pk=pk)
    access.require(request, "course.approve", course)
    try:
        services.approve_course(actor=request.user, course=course, request=request)
    except ValidationError as exc:
        messages.error(request, exc.messages[0])
    else:
        messages.success(request, f"{course.code} approved: offerings can now be created.")
    return redirect("courses:admin")


# --------------------------------------------------------------------------- enrolments
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def enrolments(request, pk):
    offering = _offering(pk)
    access.require(request, "enrolment.read", offering)
    can_manage = access.has_perm(request.user, "enrolment.manage", offering)
    form = EnrolForm()
    if request.method == "POST":
        access.require(request, "enrolment.manage", offering)
        form = EnrolForm(request.POST)
        if form.is_valid():
            student = form.cleaned_data["university_id"]
            try:
                services.enrol(actor=request.user, offering=offering, student=student, request=request)
            except ValidationError as exc:
                form.add_error("university_id", exc)
            else:
                messages.success(request, f"{student.university_id} enrolled.")
                return redirect("courses:enrolments", pk=offering.pk)
    rows = (
        Enrolment.objects.filter(offering=offering)
        .select_related("student")
        .order_by("status", "student__name")
    )
    return render(
        request,
        "courses/enrolments.html",
        {
            "offering": offering,
            "rows": rows,
            "form": form,
            "can_manage": can_manage,
            "withdraw_form": WithdrawForm(),
        },
    )


@login_required
@require_POST
def withdraw(request, pk):
    enrolment = get_object_or_404(
        Enrolment.objects.select_related("offering__course__department", "student"), pk=pk
    )
    access.require(request, "enrolment.manage", enrolment.offering)
    form = WithdrawForm(request.POST)
    if not form.is_valid():
        messages.error(request, "A reason is required to withdraw a student.")
    else:
        try:
            services.withdraw(
                actor=request.user, enrolment=enrolment, reason=form.cleaned_data["reason"], request=request
            )
        except ValidationError as exc:
            messages.error(request, exc.messages[0])
        else:
            messages.success(request, f"{enrolment.student.university_id} withdrawn.")
    return redirect("courses:enrolments", pk=enrolment.offering_id)
