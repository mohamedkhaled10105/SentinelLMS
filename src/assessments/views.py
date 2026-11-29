"""Assessment pages (proposal 2.4): assignments and submissions, quizzes, the gradebook and the
grade workflow. Permission checks against the object's scope here; state rules in services."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from accounts.models import User
from audit import services as audit
from content import uploads
from courses.models import CourseOffering
from rbac import access

from . import services
from .forms import (
    AssignmentForm,
    ChangeRequestForm,
    GradeForm,
    QuestionForm,
    QuizForm,
    ReasonForm,
    ReceiptForm,
    SubmissionForm,
)
from .models import Assignment, Grade, Quiz, QuizAttempt, QuizQuestion, Submission

OFFERING_RELATED = "offering__course__department"


def _offering(pk):
    return get_object_or_404(CourseOffering.objects.select_related("course__department", "term"), pk=pk)


def _assignment(pk):
    return get_object_or_404(Assignment.objects.select_related(OFFERING_RELATED, "offering__term"), pk=pk)


def _quiz(pk):
    return get_object_or_404(Quiz.objects.select_related(OFFERING_RELATED, "offering__term"), pk=pk)


def _item(kind, pk):
    if kind == "assignment":
        return _assignment(pk)
    if kind == "quiz":
        return _quiz(pk)
    raise Http404


def _redirect_item(item):
    if isinstance(item, Assignment):
        return redirect("assessments:assignment", pk=item.pk)
    return redirect("assessments:quiz", pk=item.pk)


# --------------------------------------------------------------------------- assignments
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def assignment_form(request, offering_pk=None, pk=None):
    assignment = _assignment(pk) if pk else Assignment(offering=_offering(offering_pk))
    access.require(request, "assessment.manage", assignment.offering)
    if assignment.pk and assignment.is_locked:
        raise PermissionDenied("assessment.manage.locked")
    form = AssignmentForm(request.POST or None, instance=assignment)
    if request.method == "POST" and form.is_valid():
        creating = assignment._state.adding
        form.save()
        audit.record(
            "assessment.create" if creating else "assessment.update",
            obj=assignment,
            request=request,
            details={"title": assignment.title, "due_at": assignment.due_at.isoformat()},
        )
        messages.success(request, "Assignment saved.")
        return redirect("assessments:assignment", pk=assignment.pk)
    return render(
        request, "assessments/assignment_form.html", {"form": form, "offering": assignment.offering}
    )


@login_required
@require_POST
def assignment_delete(request, pk):
    assignment = _assignment(pk)
    access.require(request, "assessment.manage", assignment.offering)
    if assignment.grades.exists() or assignment.submissions.exists():
        messages.error(request, "This assignment already has submissions or grades and cannot be deleted.")
        return redirect("assessments:assignment", pk=pk)
    audit.record("assessment.delete", obj=assignment, request=request, details={"title": assignment.title})
    assignment.delete()  # soft delete
    messages.success(request, "Assignment deleted.")
    return redirect("courses:detail", pk=assignment.offering_id)


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def assignment_detail(request, pk):
    assignment = _assignment(pk)
    access.require(request, "assessment.read", assignment)
    user = request.user
    can_submit = access.has_perm(user, "submission.create_own", assignment.offering)
    own = Submission.objects.filter(assignment=assignment, student=user).select_related("file").first()
    form = SubmissionForm()
    if request.method == "POST":
        access.require(request, "submission.create_own", assignment.offering)
        form = SubmissionForm(request.POST, request.FILES)
        if form.is_valid():
            try:
                submission = services.submit(
                    student=user, assignment=assignment, upload=form.cleaned_data["upload"], request=request
                )
            except ValidationError as exc:
                form.add_error("upload", exc)
            else:
                messages.success(
                    request,
                    "Submitted"
                    + (" (late)" if submission.is_late else "")
                    + ". Keep your receipt code below.",
                )
                return redirect("assessments:assignment", pk=pk)
    own_grade = None
    if can_submit:
        own_grade = Grade.objects.filter(
            assignment=assignment, student=user, status__in=[Grade.Status.RELEASED, Grade.Status.LOCKED]
        ).first()
    return render(
        request,
        "assessments/assignment.html",
        {
            "assignment": assignment,
            "offering": assignment.offering,
            "window": services.submission_window(assignment),
            "can_submit": can_submit,
            "can_manage": access.has_perm(user, "assessment.manage", assignment.offering),
            "can_grade": access.has_perm(user, "grade.read", assignment.offering),
            "own": own,
            "receipt": services.receipt_for(own) if own else None,
            "own_grade": own_grade,
            "form": form,
        },
    )


@never_cache
@login_required
@require_GET
def submission_download(request, pk):
    sub = get_object_or_404(
        Submission.objects.select_related("assignment__offering__course__department", "file", "student"),
        pk=pk,
    )
    own = sub.student_id == request.user.pk
    access.require(request, "submission.read_own" if own else "submission.read", sub)
    if not sub.file.is_downloadable:
        raise Http404
    path = uploads.clean_path(sub.file)
    if not path.is_file():
        raise Http404
    audit.record(
        "submission.download",  # sensitive download (proposal 5.5)
        obj=sub,
        request=request,
        details={"student": sub.student.university_id, "sha256": sub.sha256},
    )
    name = f"{sub.student.university_id}-{sub.file.original_name}"
    response = FileResponse(
        open(path, "rb"), as_attachment=True, filename=name, content_type=sub.file.mime_type
    )  # noqa: SIM115
    response["Content-Security-Policy"] = "sandbox; default-src 'none'"
    response["Cache-Control"] = "private, no-store"
    return response


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def receipt_verify(request):
    form = ReceiptForm(request.POST or None)
    result = None
    if request.method == "POST" and form.is_valid():
        result = services.verify_receipt(form.cleaned_data["token"])
        if result is not None:
            sub = result["submission"]
            own = sub.student_id == request.user.pk
            if not (own or access.has_perm(request.user, "submission.read", sub)):
                result = None  # do not confirm receipts outside the user's scope
        audit.record(
            "submission.receipt_verify",
            request=request,
            details={"valid": result is not None},
        )
        if result is None:
            form.add_error("token", "This receipt is not valid (it was altered, or it is not in your scope).")
    return render(request, "assessments/receipt.html", {"form": form, "result": result})


# --------------------------------------------------------------------------- quizzes
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def quiz_form(request, offering_pk=None, pk=None):
    quiz = _quiz(pk) if pk else Quiz(offering=_offering(offering_pk))
    access.require(request, "assessment.manage", quiz.offering)
    if quiz.pk and quiz.attempts.exists():
        messages.error(request, "Students have already attempted this quiz; it can no longer be changed.")
        return redirect("assessments:quiz", pk=quiz.pk)
    form = QuizForm(request.POST or None, instance=quiz)
    if request.method == "POST" and form.is_valid():
        creating = quiz._state.adding
        form.save()
        audit.record(
            "assessment.create" if creating else "assessment.update",
            obj=quiz,
            request=request,
            details={"title": quiz.title},
        )
        messages.success(request, "Quiz saved. Add the questions below.")
        return redirect("assessments:quiz", pk=quiz.pk)
    return render(request, "assessments/quiz_form.html", {"form": form, "offering": quiz.offering})


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def quiz_detail(request, pk):
    quiz = _quiz(pk)
    access.require(request, "assessment.read", quiz)
    user = request.user
    can_manage = access.has_perm(user, "assessment.manage", quiz.offering)
    question_form = QuestionForm()
    if request.method == "POST":
        access.require(request, "assessment.manage", quiz.offering)
        if quiz.attempts.exists():
            raise PermissionDenied("assessment.manage.attempted")
        question_form = QuestionForm(request.POST)
        if question_form.is_valid():
            d = question_form.cleaned_data
            top = quiz.questions.order_by("-position").first()
            QuizQuestion.objects.create(
                quiz=quiz,
                position=(top.position + 1) if top else 0,
                type=d["type"],
                text=d["text"],
                options=d["option_list"],
                correct_answer=d["correct_answer"],
                points=d["points"],
            )
            audit.record("quiz.question_add", obj=quiz, request=request, details={"type": d["type"]})
            messages.success(request, "Question added.")
            return redirect("assessments:quiz", pk=pk)
    can_attempt = access.has_perm(user, "quiz.attempt", quiz.offering)
    attempts = (
        QuizAttempt.objects.filter(quiz=quiz, student=user).order_by("attempt_number") if can_attempt else []
    )
    own_grade = None
    if can_attempt:
        own_grade = Grade.objects.filter(
            quiz=quiz, student=user, status__in=[Grade.Status.RELEASED, Grade.Status.LOCKED]
        ).first()
    return render(
        request,
        "assessments/quiz.html",
        {
            "quiz": quiz,
            "offering": quiz.offering,
            "state": services.quiz_state(quiz),
            "can_manage": can_manage,
            "can_grade": access.has_perm(user, "grade.read", quiz.offering),
            "can_attempt": can_attempt,
            "attempts": attempts,
            "attempts_left": max(quiz.max_attempts - len(attempts), 0) if can_attempt else 0,
            "questions": quiz.questions.all() if can_manage else None,  # staff only: includes answers
            "question_form": question_form if can_manage and not quiz.attempts.exists() else None,
            "own_grade": own_grade,
        },
    )


@login_required
@require_POST
def quiz_start(request, pk):
    quiz = _quiz(pk)
    access.require(request, "quiz.attempt", quiz.offering)
    try:
        attempt = services.start_attempt(quiz=quiz, student=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, exc.messages[0])
        return redirect("assessments:quiz", pk=pk)
    return redirect("assessments:attempt", pk=attempt.pk)


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def attempt(request, pk):
    att = get_object_or_404(QuizAttempt.objects.select_related("quiz__" + OFFERING_RELATED), pk=pk)
    if att.student_id != request.user.pk:
        raise PermissionDenied("quiz.attempt.other")  # nobody opens another person's attempt
    access.require(request, "quiz.attempt", att.quiz.offering)
    if att.submitted_at is not None:
        return redirect("assessments:quiz", pk=att.quiz_id)
    questions = list(att.quiz.questions.all())
    if request.method == "POST":
        answers = {}
        for q in questions:
            key = f"q_{q.pk}"
            if q.type == QuizQuestion.Type.MULTIPLE:
                answers[str(q.pk)] = request.POST.getlist(key)[:20]
            else:
                answers[str(q.pk)] = (request.POST.get(key) or "")[:500]
        try:
            services.submit_attempt(attempt=att, answers=answers, request=request)
        except ValidationError as exc:
            messages.error(request, exc.messages[0])
        else:
            messages.success(request, "Quiz submitted.")
        return redirect("assessments:quiz", pk=att.quiz_id)
    # Only the text and the options go to the browser: never the correct answers or points logic.
    view_questions = [
        {"id": q.pk, "text": q.text, "type": q.type, "options": list(enumerate(q.options, start=1))}
        for q in questions
    ]
    return render(
        request,
        "assessments/attempt.html",
        {"attempt": att, "quiz": att.quiz, "questions": view_questions, "now": timezone.now()},
    )


# --------------------------------------------------------------------------- gradebook
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def gradebook(request, kind, pk):
    item = _item(kind, pk)
    offering = item.offering
    access.require(request, "grade.read", offering)
    user = request.user
    if request.method == "POST":
        _gradebook_action(request, item)
        return redirect("assessments:gradebook", kind=kind, pk=pk)
    from audit import services as audit

    # FERPA 99.32: record each view of other people's education records.
    audit.record("record.view", actor=user, obj=item, request=request, details={"record": "gradebook"})
    students = services.enrolled_students(offering)
    grades = {g.student_id: g for g in Grade.objects.filter(**services.item_filter(item))}
    subs = {}
    if isinstance(item, Assignment):
        subs = {s.student_id: s for s in Submission.objects.filter(assignment=item).select_related("file")}
    best = services.best_quiz_scores(item) if isinstance(item, Quiz) else {}
    rows = [
        {"student": s, "grade": grades.get(s.pk), "submission": subs.get(s.pk), "best": best.get(s.pk)}
        for s in students
    ]
    statuses = {g.status for g in grades.values()}
    return render(
        request,
        "assessments/gradebook.html",
        {
            "item": item,
            "kind": kind,
            "offering": offering,
            "rows": rows,
            "can_draft": access.has_perm(user, "grade.draft", offering) and not item.is_locked,
            "can_release": access.has_perm(user, "grade.release", offering) and "draft" in statuses,
            "can_approve": access.has_perm(user, "grade_sheet.approve", offering)
            and bool(grades)
            and "draft" not in statuses
            and item.sheet_approved_at is None,
            "can_request": access.has_perm(user, "grade_change.request", offering) and item.is_locked,
            "can_submissions": access.has_perm(user, "submission.read", offering),
            "change_form": ChangeRequestForm(),
        },
    )


def _gradebook_action(request, item):
    offering, user, action = item.offering, request.user, request.POST.get("action")
    try:
        if action == "save":
            access.require(request, "grade.draft", offering)
            student = get_object_or_404(User, pk=request.POST.get("student"))
            if student not in services.enrolled_students(offering):
                raise PermissionDenied("grade.draft.not_enrolled")
            form = GradeForm(request.POST)
            if not form.is_valid():
                raise ValidationError("Enter a valid score.")
            d = form.cleaned_data
            services.save_grade(
                actor=user,
                item=item,
                student=student,
                score=d["score"],
                feedback=d["feedback"],
                reason=d["reason"],
                request=request,
            )
            messages.success(request, f"Grade saved for {student.university_id}.")
        elif action == "import_quiz" and isinstance(item, Quiz):
            access.require(request, "grade.draft", offering)
            n = services.import_quiz_scores(actor=user, quiz=item, request=request)
            messages.success(request, f"{n} quiz score(s) imported as drafts.")
        elif action == "release":
            access.require(request, "grade.release", offering)
            n = services.release(actor=user, item=item, request=request)
            messages.success(request, f"{n} grade(s) released to students.")
        elif action == "approve":
            access.require(request, "grade_sheet.approve", offering)
            services.approve_sheet(actor=user, item=item, request=request)
            messages.success(request, "Grade sheet approved. The Examinations Officer can now lock it.")
        else:
            raise PermissionDenied("gradebook.action")
    except ValidationError as exc:
        messages.error(request, exc.messages[0])


# ---------------------------------------------------------------- grade sheets (Examinations Officer)
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def grade_sheets(request):
    access.require(request, "grade_sheet.lock", access.INSTITUTION)
    if request.method == "POST":
        item = _item(request.POST.get("kind"), request.POST.get("pk"))
        try:
            n = services.lock_sheet(actor=request.user, item=item, request=request)
        except ValidationError as exc:
            messages.error(request, exc.messages[0])
        else:
            messages.success(request, f"Grade sheet locked ({n} grades).")
        return redirect("assessments:grade_sheets")
    sheets = []
    for model, kind in ((Assignment, "assignment"), (Quiz, "quiz")):
        for item in model.objects.filter(sheet_approved_at__isnull=False).select_related(
            "offering__course", "offering__term", "sheet_approved_by"
        ):
            sheets.append({"item": item, "kind": kind, "grades": item.grades.count()})
    sheets.sort(key=lambda r: (r["item"].is_locked, r["item"].sheet_approved_at), reverse=False)
    # Counts only: the Examinations Officer locks sheets but does not read or change marks.
    return render(request, "assessments/grade_sheets.html", {"sheets": sheets})


# --------------------------------------------------------------------------- changes after lock
@never_cache
@login_required
@require_GET
def grade_changes(request):
    user = request.user
    if not any(
        access.has_any(user, p)
        for p in ("grade_change.endorse", "grade_change.approve", "grade_change.request")
    ):
        raise PermissionDenied("grade_change.list")
    pending = Grade.objects.filter(change_requested_by__isnull=False).select_related(
        "student",
        "assignment__offering__course__department",
        "quiz__offering__course__department",
        "change_requested_by",
        "change_endorsed_by",
    )
    rows = []
    for g in pending:
        item = g.assignment or g.quiz
        can_endorse = (
            access.has_perm(user, "grade_change.endorse", item.offering) and not g.change_endorsed_by_id
        )
        can_approve = access.has_perm(user, "grade_change.approve", item.offering) and bool(
            g.change_endorsed_by_id
        )
        mine = access.has_perm(user, "grade_change.request", item.offering)
        if can_endorse or can_approve or mine:
            rows.append({"grade": g, "item": item, "can_endorse": can_endorse, "can_approve": can_approve})
    return render(request, "assessments/grade_changes.html", {"rows": rows, "reject_form": ReasonForm()})


@login_required
@require_POST
def grade_change_action(request, pk, action):
    grade = get_object_or_404(
        Grade.objects.select_related(
            "assignment__offering__course__department", "quiz__offering__course__department"
        ),
        pk=pk,
    )
    item = grade.assignment or grade.quiz
    user = request.user
    try:
        if action == "request":
            access.require(request, "grade_change.request", item.offering)
            form = ChangeRequestForm(request.POST)
            if not form.is_valid():
                raise ValidationError("Enter the corrected score and a reason.")
            services.request_change(
                actor=user,
                grade=grade,
                new_score=form.cleaned_data["new_score"],
                reason=form.cleaned_data["reason"],
                request=request,
            )
            messages.success(request, "Change requested. The Head of Department must endorse it.")
            return redirect("assessments:gradebook", kind=services.item_kind(item), pk=item.pk)
        if action == "endorse":
            access.require(request, "grade_change.endorse", item.offering)
            services.endorse_change(actor=user, grade=grade, request=request)
            messages.success(request, "Change endorsed. The Registrar must approve it.")
        elif action == "approve":
            access.require(request, "grade_change.approve", item.offering)
            services.approve_change(actor=user, grade=grade, request=request)
            messages.success(request, "Change approved and recorded in the grade history.")
        elif action == "reject":
            if not (
                access.has_perm(user, "grade_change.endorse", item.offering)
                or access.has_perm(user, "grade_change.approve", item.offering)
            ):
                raise PermissionDenied("grade_change.reject")
            form = ReasonForm(request.POST)
            if not form.is_valid():
                raise ValidationError("A reason is required to reject a change.")
            services.reject_change(
                actor=user, grade=grade, reason=form.cleaned_data["reason"], request=request
            )
            messages.success(request, "Change rejected.")
        else:
            raise Http404
    except ValidationError as exc:
        messages.error(request, exc.messages[0])
    return redirect("assessments:grade_changes")


# --------------------------------------------------------------------------- student: my grades
@never_cache
@login_required
@require_GET
def my_grades(request):
    if not access.has_any(request.user, "grade.read_own"):
        raise PermissionDenied("grade.read_own")
    # Released and locked only: draft grades are never shown to students (proposal 2.4).
    grades = (
        Grade.objects.filter(student=request.user, status__in=[Grade.Status.RELEASED, Grade.Status.LOCKED])
        .select_related("assignment__offering__course", "quiz__offering__course")
        .order_by("-released_at")
    )
    rows = [g for g in grades if access.has_perm(request.user, "grade.read_own", g)]
    return render(request, "assessments/my_grades.html", {"grades": rows})
