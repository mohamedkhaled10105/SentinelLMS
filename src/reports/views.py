"""Dashboards (Executive), faculty reports (Dean), course specifications and anonymised results (QA),
transcripts (Registrar) and the exam timetable (Examinations Officer)."""

from __future__ import annotations

import csv

from django import forms
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from assessments import exams
from assessments.models import ExamSession
from audit import services as audit
from core import ratelimit
from core.net import client_ip
from courses.models import CourseOffering
from organisation.models import Faculty
from rbac import access

from . import services

DT = forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")


class ExamForm(forms.Form):
    offering = forms.ModelChoiceField(queryset=CourseOffering.objects.select_related("course", "term"))
    kind = forms.ChoiceField(choices=ExamSession.Kind.choices)
    starts_at = forms.DateTimeField(widget=DT, help_text="UTC")
    ends_at = forms.DateTimeField(widget=DT)
    room = forms.CharField(max_length=50)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["offering"].label_from_instance = lambda o: f"{o.course.code} {o.term.code}-{o.section}"


class LookupForm(forms.Form):
    university_id = forms.CharField(max_length=32, label="Student university ID")


class TokenForm(forms.Form):
    token = forms.CharField(widget=forms.Textarea(attrs={"rows": 4}), label="Verification code")


def _csv(name: str, header: list, rows: list) -> HttpResponse:
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{name}.csv"'
    response["Cache-Control"] = "no-store"
    writer = csv.writer(response)
    writer.writerow(header)
    for row in rows:
        writer.writerow([services.csv_safe(v) for v in row])
    return response


def _table_rows(rows):
    for r in rows:
        yield [r["label"], r["students"], r["pass_rate"], r["attendance"], *r["bands"].values()]


HEADER = ["Group", "Students", "Pass rate %", "Attendance %", *[b for b, _ in services.BANDS]]


# --------------------------------------------------------------------------- Executive
@never_cache
@login_required
def dashboard(request):
    access.require(request, "report.aggregate")
    rows = services.institution_dashboard()
    if request.GET.get("format") == "csv":
        audit.record("report.export", actor=request.user, request=request, details={"report": "institution"})
        return _csv("sentinellms-institution", HEADER, _table_rows(rows))
    return render(
        request, "reports/dashboard.html", {"rows": rows, "bands": services.BANDS, "k": services.MIN_CELL}
    )


# --------------------------------------------------------------------------- Dean
@never_cache
@login_required
def faculties(request):
    if not access.has_any(request.user, "report.faculty"):
        raise PermissionDenied("report.faculty")
    allowed = [
        f for f in Faculty.objects.order_by("name") if access.has_perm(request.user, "report.faculty", f)
    ]
    if len(allowed) == 1:
        return redirect("reports:faculty", pk=allowed[0].pk)
    return render(request, "reports/faculties.html", {"faculties": allowed})


@never_cache
@login_required
def faculty(request, pk):
    fac = get_object_or_404(Faculty, pk=pk)
    access.require(request, "report.faculty", fac)
    data = services.faculty_report(fac)
    if request.GET.get("format") == "csv":
        audit.record(
            "report.export", actor=request.user, obj=fac, request=request, details={"report": "faculty"}
        )
        return _csv(f"sentinellms-{fac.code.lower()}", HEADER, _table_rows(data["by_offering"]))
    return render(
        request,
        "reports/faculty.html",
        {"faculty": fac, "bands": services.BANDS, "k": services.MIN_CELL, **data},
    )


# --------------------------------------------------------------------------- QA
@never_cache
@login_required
def qa(request):
    access.require(request, "qa.read_specs")
    return render(
        request,
        "reports/qa.html",
        {
            "specs": services.course_specs(),
            "can_results": access.has_perm(request.user, "qa.read_anonymised_results", access.INSTITUTION),
        },
    )


@never_cache
@login_required
def qa_results(request, offering_pk):
    access.require(request, "qa.read_anonymised_results")
    offering = get_object_or_404(CourseOffering.objects.select_related("course", "term"), pk=offering_pk)
    data = services.anonymised_results(offering)
    audit.record(
        "record.view",
        actor=request.user,
        obj=offering,
        request=request,
        details={"record": "anonymised_results"},
    )
    return render(request, "reports/qa_results.html", {"offering": offering, "k": services.MIN_CELL, **data})


# --------------------------------------------------------------------------- transcripts
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def transcript_lookup(request):
    access.require(request, "transcript.issue")
    form = LookupForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        student = (
            get_user_model().objects.filter(university_id=form.cleaned_data["university_id"].strip()).first()
        )
        if student is not None:
            return redirect("reports:transcript", student_pk=student.pk)
        form.add_error("university_id", "No account with that university ID.")
    return render(request, "reports/transcript_lookup.html", {"form": form})


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def transcript(request, student_pk):
    student = get_object_or_404(get_user_model(), pk=student_pk)
    own = student.pk == request.user.pk and access.has_any(request.user, "grade.read_own")
    official = access.has_perm(request.user, "transcript.issue", student)
    if not (own or official):
        raise PermissionDenied("transcript.issue")
    data = services.transcript(student.pk)
    token = None
    if request.method == "POST":
        access.require(request, "transcript.issue", student)
        token = services.sign_transcript(data, request.user)
        audit.record(
            "transcript.issue",
            actor=request.user,
            obj=student,
            request=request,
            details={"student": student.university_id},
        )
    elif not own:
        audit.record(
            "record.view",
            actor=request.user,
            obj=student,
            request=request,
            details={"record": "transcript", "student": student.university_id},
        )
    return render(request, "reports/transcript.html", {"t": data, "official": official, "token": token})


TRANSCRIPT_CHECKS_PER_HOUR = 30


@never_cache
@require_http_methods(["GET", "POST"])
def transcript_verify(request):
    """Public: an employer or another university can check a transcript code without an account.
    The page only repeats what the signed code itself contains; checks are rate-limited per IP."""
    form = TokenForm(request.POST or None)
    result = None
    if request.method == "POST" and form.is_valid():
        try:
            ratelimit.hit(
                "transcript-verify",
                None,
                TRANSCRIPT_CHECKS_PER_HOUR,
                "Too many checks. Try again later.",
                key=client_ip(request) or "unknown",
            )
        except ValidationError as exc:
            form.add_error(None, " ".join(exc.messages))
        else:
            result = services.verify_transcript(form.cleaned_data["token"])
            audit.record("transcript.verify", request=request, outcome="success" if result else "denied")
            if result is None:
                form.add_error(
                    "token", "This code is not valid: it was changed or not issued by SentinelLMS."
                )
    return render(request, "reports/transcript_verify.html", {"form": form, "result": result})


# --------------------------------------------------------------------------- exams
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def exam_timetable(request):
    user = request.user
    can_exam = access.has_perm(user, "exam.timetable", access.INSTITUTION)
    can_resit = access.has_perm(user, "exam.resit", access.INSTITUTION)
    if not (can_exam or can_resit):
        raise PermissionDenied("exam.timetable")
    form = ExamForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        kind = form.cleaned_data["kind"]
        access.require(request, "exam.resit" if kind == ExamSession.Kind.RESIT else "exam.timetable")
        try:
            exams.schedule(actor=user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, "Session scheduled.")
            return redirect("reports:exams")
    sessions = ExamSession.objects.select_related("offering__course", "offering__term")
    rows = [(s, len(exams.participants(s))) for s in sessions]
    return render(request, "reports/exams.html", {"form": form, "rows": rows})


@never_cache
@login_required
def my_exams(request):
    if not access.has_any(request.user, "enrolment.read_own"):
        raise Http404
    return render(request, "reports/my_exams.html", {"sessions": exams.my_exams(request.user)})
