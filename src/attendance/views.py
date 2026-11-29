"""Attendance taking, own attendance, and the academic advisor's pages."""

from __future__ import annotations

import uuid
from datetime import date

from django import forms
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from courses.models import CourseOffering, Enrolment
from rbac import access

from . import services
from .models import AdvisingLink, AttendanceRecord


class NotesForm(forms.Form):
    notes = forms.CharField(
        required=False,
        max_length=10_000,
        widget=forms.Textarea(attrs={"rows": 6}),
        help_text="Stored encrypted. The student can obtain a copy through a data access request.",
    )


def _offering(pk) -> CourseOffering:
    return get_object_or_404(CourseOffering.objects.select_related("course__department", "term"), pk=pk)


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def take(request, offering_pk):
    offering = _offering(offering_pk)
    access.require(request, "attendance.read", offering)
    can_record = access.has_perm(request.user, "attendance.record", offering)
    students = services.enrolled_students(offering)
    session_date = timezone.localdate()
    if request.method == "POST":
        access.require(request, "attendance.record", offering)
        try:
            session_date = date.fromisoformat(request.POST.get("session_date", ""))
            statuses = {}
            for s in students:
                value = request.POST.get(f"status_{s.pk}")
                if value:
                    statuses[s.pk] = value
            for key in request.POST:  # anything for a student who is not enrolled is refused
                if key.startswith("status_"):
                    if uuid.UUID(key[7:]) not in {s.pk for s in students}:
                        raise ValidationError("Attendance can only be recorded for enrolled students.")
            changed = services.record_session(
                actor=request.user,
                offering=offering,
                session_date=session_date,
                statuses=statuses,
                request=request,
            )
        except ValueError:
            messages.error(request, "Enter a valid date.")
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, f"Attendance saved ({changed} records written or corrected).")
            return redirect("attendance:take", offering_pk=offering.pk)
    current = {
        r.student_id: r.status
        for r in AttendanceRecord.objects.filter(offering=offering, session_date=session_date)
    }
    dates, rows = services.offering_sheet(offering)
    return render(
        request,
        "attendance/take.html",
        {
            "offering": offering,
            "can_record": can_record,
            "session_date": session_date,
            "session_date_iso": session_date.isoformat(),
            "students": [(s, current.get(s.pk, "")) for s in students],
            "statuses": AttendanceRecord.Status.choices,
            "dates": dates,
            "rows": rows,
            "threshold": services.THRESHOLD,
        },
    )


@never_cache
@login_required
def mine(request):
    if not access.has_any(request.user, "attendance.read_own"):
        raise PermissionDenied("attendance.read_own")
    offerings = [
        e.offering
        for e in Enrolment.objects.filter(
            student=request.user, status=Enrolment.Status.ENROLLED
        ).select_related("offering__course", "offering__term", "offering__course__department")
        if access.has_perm(request.user, "attendance.read_own", e.offering)
    ]
    return render(
        request,
        "attendance/mine.html",
        {
            "summaries": [services.summary(request.user, o) for o in offerings],
            "threshold": services.THRESHOLD,
        },
    )


@never_cache
@login_required
def advisees(request):
    if not access.has_any(request.user, "advising.read"):
        raise PermissionDenied("advising.read")
    links = [
        link
        for link in AdvisingLink.objects.filter(advisor=request.user, is_active=True).select_related(
            "student"
        )
        if access.has_perm(request.user, "advising.read", link.student)
    ]
    rows = []
    for link in links:
        overview = services.advisee_overview(link.student)
        rows.append({"student": link.student, "flagged": any(s.flagged for s in overview["attendance"])})
    return render(request, "attendance/advisees.html", {"rows": rows, "threshold": services.THRESHOLD})


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def advisee(request, student_pk):
    student = get_object_or_404(get_user_model(), pk=student_pk)
    access.require(request, "advising.read", student)
    link = AdvisingLink.objects.filter(advisor=request.user, student=student, is_active=True).first()
    can_write = link is not None and access.has_perm(request.user, "advising.write_notes", student)
    form = NotesForm(request.POST or None, initial={"notes": link.notes if link else ""})
    if request.method == "POST":
        access.require(request, "advising.write_notes", student)
        if link is None:
            raise PermissionDenied("advising.write_notes")
        if form.is_valid():
            services.save_notes(
                actor=request.user, link=link, notes=form.cleaned_data["notes"], request=request
            )
            messages.success(request, "Notes saved.")
            return redirect("attendance:advisee", student_pk=student.pk)
    from audit import services as audit

    audit.record(
        "record.view",
        actor=request.user,
        obj=student,
        request=request,
        details={"record": "advisee_overview", "student": student.university_id},
    )
    return render(
        request,
        "attendance/advisee.html",
        {
            "student": student,
            "form": form if can_write else None,
            "threshold": services.THRESHOLD,
            **services.advisee_overview(student),
        },
    )
