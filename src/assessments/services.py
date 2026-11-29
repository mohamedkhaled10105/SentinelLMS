"""Assessment rules (proposal 2.4, 5.2): submissions, quizzes and the grade workflow
draft -> released -> sheet approved -> locked -> (request, endorse, approve) change.

Callers check the *permission* (rbac.access) first; these functions enforce the *state* rules
(deadlines, timers, grade states, separation of duties) and audit every change. State rules are
also backed by database constraints where possible.
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

from django.conf import settings
from django.core import signing
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Max
from django.utils import timezone

from audit import services as audit
from content import uploads
from courses.models import Enrolment

from .models import Assignment, Grade, GradeChange, Quiz, QuizAttempt, Submission

RECEIPT_SALT = "sentinel.submission-receipt"
SUBMISSIONS_PER_HOUR = 10
QUIZ_GRACE = timedelta(seconds=30)  # network delay allowance after the server-side deadline


def item_filter(item) -> dict:
    return {"assignment": item} if isinstance(item, Assignment) else {"quiz": item}


def item_kind(item) -> str:
    return "assignment" if isinstance(item, Assignment) else "quiz"


def enrolled_students(offering):
    return [
        e.student
        for e in Enrolment.objects.filter(offering=offering, status=Enrolment.Status.ENROLLED)
        .select_related("student")
        .order_by("student__name")
    ]


# --------------------------------------------------------------------------- submissions
def submission_window(assignment: Assignment, now=None) -> str:
    """'open', 'late' or 'closed' (server time only)."""
    now = now or timezone.now()
    if now <= assignment.due_at:
        return "open"
    if assignment.late_until and now <= assignment.late_until:
        return "late"
    return "closed"


def _throttle_submissions(user) -> None:
    key = f"sentinel:submissions:{user.pk}:{timezone.now():%Y%m%d%H}"
    count = cache.get_or_set(key, 0, 3600)
    if count >= SUBMISSIONS_PER_HOUR:
        raise ValidationError("Too many submissions in the last hour. Please try again later.")
    cache.incr(key)


def submit(*, student, assignment: Assignment, upload, request=None) -> Submission:
    window = submission_window(assignment)
    if window == "closed":
        raise ValidationError("The deadline for this assignment has passed; submissions are closed.")
    if assignment.is_locked:
        raise ValidationError("Grades for this assignment are locked; submissions are closed.")
    _throttle_submissions(student)
    stored = uploads.store_upload(upload, user=student)
    previous = Submission.objects.filter(assignment=assignment, student=student).first()
    if previous is not None:
        previous.delete()  # soft delete: the earlier attempt stays in the history
    submission = Submission.objects.create(
        assignment=assignment,
        student=student,
        file=stored,
        submitted_at=timezone.now(),  # server time, never from the form
        is_late=window == "late",
        sha256=stored.sha256,
    )
    audit.record(
        "submission.create",
        actor=student,
        obj=submission,
        request=request,
        details={
            "assignment": str(assignment.pk),
            "sha256": stored.sha256,
            "late": submission.is_late,
            "replaces": str(previous.pk) if previous else None,
        },
    )
    file_id = str(stored.pk)
    transaction.on_commit(lambda: _queue_scan(file_id), robust=True)
    return submission


def _queue_scan(file_id: str) -> None:
    from content.tasks import scan_file

    scan_file.delay(file_id)


def receipt_for(submission: Submission) -> str:
    """A tamper-proof receipt (HMAC-signed with the server's secret key): proves which file
    (SHA-256) was submitted and when, without trusting the student's or the server's later word."""
    return signing.dumps(
        {
            "s": str(submission.pk),
            "a": str(submission.assignment_id),
            "u": submission.student.university_id,
            "h": submission.sha256,
            "t": submission.submitted_at.isoformat(),
            "l": submission.is_late,
        },
        salt=RECEIPT_SALT,
        compress=True,
    )


def verify_receipt(token: str) -> dict | None:
    """Return the receipt's contents if the signature is valid AND it matches a stored submission."""
    try:
        data = signing.loads(token.strip(), salt=RECEIPT_SALT)
    except signing.BadSignature:
        return None
    sub = (
        Submission.all_objects.filter(pk=data.get("s"))
        .select_related("assignment__offering", "student")
        .first()
    )
    if sub is None or sub.sha256 != data.get("h") or sub.submitted_at.isoformat() != data.get("t"):
        return None
    return {"submission": sub, **data}


# --------------------------------------------------------------------------- quizzes
def quiz_state(quiz: Quiz, now=None) -> str:
    now = now or timezone.now()
    if now < quiz.opens_at:
        return "not_open"
    if now > quiz.closes_at:
        return "closed"
    return "open"


def open_attempt(quiz: Quiz, student) -> QuizAttempt | None:
    return (
        QuizAttempt.objects.filter(quiz=quiz, student=student, submitted_at__isnull=True)
        .order_by("-attempt_number")
        .first()
    )


def start_attempt(*, quiz: Quiz, student, request=None) -> QuizAttempt:
    if quiz_state(quiz) != "open":
        raise ValidationError("This quiz is not open.")
    current = open_attempt(quiz, student)
    if current is not None and timezone.now() <= current.deadline_at + QUIZ_GRACE:
        return current  # resume; the timer keeps running on the server
    if current is not None:
        _finish_attempt(current, {}, expired=True)
    used = QuizAttempt.objects.filter(quiz=quiz, student=student).count()
    if used >= quiz.max_attempts:
        raise ValidationError("You have used all your attempts for this quiz.")
    now = timezone.now()
    attempt = QuizAttempt.objects.create(
        quiz=quiz,
        student=student,
        attempt_number=used + 1,
        started_at=now,
        deadline_at=min(now + timedelta(minutes=quiz.time_limit_minutes), quiz.closes_at),
    )
    audit.record("quiz.start", actor=student, obj=attempt, request=request, details={"quiz": str(quiz.pk)})
    return attempt


def mark(question, answer) -> Decimal:
    """Server-side marking. Answers are compared with the stored correct answer, which is never
    sent to the browser."""
    correct = question.correct_answer
    if question.type == question.Type.SINGLE:
        ok = answer is not None and str(answer) == str(correct)
    elif question.type == question.Type.MULTIPLE:
        given = {str(a) for a in (answer or [])}
        ok = given == {str(c) for c in correct}
    else:
        accepted = correct if isinstance(correct, list) else [correct]
        ok = (answer or "").strip().casefold() in {str(a).strip().casefold() for a in accepted}
    return question.points if ok else Decimal(0)


def submit_attempt(*, attempt: QuizAttempt, answers: dict, request=None) -> QuizAttempt:
    if attempt.submitted_at is not None:
        raise ValidationError("This attempt has already been submitted.")
    expired = timezone.now() > attempt.deadline_at + QUIZ_GRACE
    _finish_attempt(attempt, {} if expired else answers, expired=expired)
    audit.record(
        "quiz.submit",
        actor=attempt.student,
        obj=attempt,
        request=request,
        details={"quiz": str(attempt.quiz_id), "score": str(attempt.score), "expired": expired},
    )
    if expired:
        raise ValidationError("Time was up: answers sent after the deadline were not accepted.")
    return attempt


def _finish_attempt(attempt: QuizAttempt, answers: dict, *, expired: bool) -> None:
    questions = list(attempt.quiz.questions.all())
    total = sum((mark(q, answers.get(str(q.pk))) for q in questions), Decimal(0))
    possible = sum((q.points for q in questions), Decimal(0)) or Decimal(1)
    attempt.answers = {} if expired else answers
    attempt.score = (total / possible * attempt.quiz.max_score).quantize(Decimal("0.01"))
    attempt.submitted_at = timezone.now()
    attempt.save(update_fields=["answers", "score", "submitted_at", "updated_at"])


def best_quiz_scores(quiz: Quiz) -> dict:
    rows = (
        QuizAttempt.objects.filter(quiz=quiz, submitted_at__isnull=False)
        .values("student_id")
        .annotate(best=Max("score"))
    )
    return {r["student_id"]: r["best"] for r in rows}


# --------------------------------------------------------------------------- grades: draft and release
def _check_score(item, score: Decimal) -> None:
    if score < 0 or score > item.max_score:
        raise ValidationError(f"The score must be between 0 and {item.max_score}.")


def save_grade(
    *, actor, item, student, score: Decimal, feedback: str, reason: str = "", request=None
) -> Grade:
    """Create or edit a grade. Drafts change freely (audited); a released grade needs a reason and
    the change goes into the permanent grade_changes history; a locked grade cannot be edited here."""
    if item.is_locked:
        raise ValidationError("This grade sheet is locked. Use a grade-change request.")
    _check_score(item, score)
    grade = Grade.objects.filter(student=student, **item_filter(item)).first()
    if grade is None:
        grade = Grade.objects.create(
            student=student, score=score, feedback=feedback, graded_by=actor, **item_filter(item)
        )
        audit.record("grade.draft", actor=actor, obj=grade, request=request, details={"score": str(score)})
        return grade
    if grade.status == Grade.Status.LOCKED:
        raise ValidationError("This grade is locked. Use a grade-change request.")
    old = grade.score
    if grade.status == Grade.Status.RELEASED and old != score:
        if not reason.strip():
            raise ValidationError("A reason is required to change a released grade.")
        GradeChange.objects.create(
            grade=grade, old_score=old, new_score=score, reason=reason.strip(), requested_by=actor
        )
    grade.score, grade.feedback, grade.graded_by = score, feedback, actor
    grade.save(update_fields=["score", "feedback", "graded_by", "updated_at"])
    audit.record(
        "grade.update" if grade.status == Grade.Status.RELEASED else "grade.draft",
        actor=actor,
        obj=grade,
        request=request,
        details={"old": str(old), "new": str(score), "reason": reason.strip() or None},
    )
    return grade


def import_quiz_scores(*, actor, quiz: Quiz, request=None) -> int:
    """Best attempt of each student becomes (or updates) their draft grade."""
    n = 0
    for student_id, best in best_quiz_scores(quiz).items():
        grade = Grade.objects.filter(student_id=student_id, quiz=quiz).first()
        if grade is not None and grade.status != Grade.Status.DRAFT:
            continue
        if grade is None:
            Grade.objects.create(student_id=student_id, quiz=quiz, score=best, graded_by=actor)
        else:
            grade.score, grade.graded_by = best, actor
            grade.save(update_fields=["score", "graded_by", "updated_at"])
        n += 1
    audit.record("grade.import_quiz", actor=actor, obj=quiz, request=request, details={"grades": n})
    return n


def release(*, actor, item, request=None) -> int:
    if item.is_locked:
        raise ValidationError("This grade sheet is locked.")
    now = timezone.now()
    n = Grade.objects.filter(status=Grade.Status.DRAFT, **item_filter(item)).update(
        status=Grade.Status.RELEASED, released_by=actor, released_at=now, updated_at=now
    )
    audit.record("grade.release", actor=actor, obj=item, request=request, details={"grades": n})
    return n


# --------------------------------------------------------------------------- grade sheet: approve and lock
def approve_sheet(*, actor, item, request=None) -> None:
    grades = Grade.objects.filter(**item_filter(item))
    if not grades.exists():
        raise ValidationError("There are no grades to approve.")
    if grades.filter(status=Grade.Status.DRAFT).exists():
        raise ValidationError("All grades must be released before the sheet can be approved.")
    if item.sheet_approved_at is not None:
        raise ValidationError("This grade sheet is already approved.")
    item.sheet_approved_by, item.sheet_approved_at = actor, timezone.now()
    item.save(update_fields=["sheet_approved_by", "sheet_approved_at", "updated_at"])
    audit.record(
        "grade_sheet.approve", actor=actor, obj=item, request=request, details={"grades": grades.count()}
    )


def lock_sheet(*, actor, item, request=None) -> int:
    if item.sheet_approved_at is None:
        raise ValidationError("The Head of Department must approve the grade sheet first.")
    if item.is_locked:
        raise ValidationError("This grade sheet is already locked.")
    if Grade.objects.filter(status=Grade.Status.DRAFT, **item_filter(item)).exists():
        raise ValidationError(
            "Draft grades were added after approval; they must be released and re-approved."
        )
    now = timezone.now()
    n = Grade.objects.filter(status=Grade.Status.RELEASED, **item_filter(item)).update(
        status=Grade.Status.LOCKED, locked_at=now, updated_at=now
    )
    item.sheet_locked_by, item.sheet_locked_at = actor, now
    item.save(update_fields=["sheet_locked_by", "sheet_locked_at", "updated_at"])
    audit.record("grade_sheet.lock", actor=actor, obj=item, request=request, details={"grades": n})
    return n


# --------------------------------------------------------------------------- changes after lock
def request_change(*, actor, grade: Grade, new_score: Decimal, reason: str, request=None) -> None:
    item = grade.assignment or grade.quiz
    if grade.status != Grade.Status.LOCKED:
        raise ValidationError("Only locked grades need a change request.")
    if grade.change_requested_by_id:
        raise ValidationError("A change request for this grade is already pending.")
    if not reason.strip():
        raise ValidationError("A reason is required.")
    _check_score(item, new_score)
    grade.change_new_score, grade.change_reason, grade.change_requested_by = new_score, reason.strip(), actor
    grade.save(update_fields=["change_new_score", "change_reason", "change_requested_by", "updated_at"])
    audit.record(
        "grade_change.request",
        actor=actor,
        obj=grade,
        request=request,
        details={"old": str(grade.score), "new": str(new_score), "reason": reason.strip()},
    )


def endorse_change(*, actor, grade: Grade, request=None) -> None:
    if not grade.change_requested_by_id or grade.change_endorsed_by_id:
        raise ValidationError("There is no change waiting for endorsement.")
    if actor.pk == grade.change_requested_by_id:
        raise ValidationError("You cannot endorse your own request.")
    grade.change_endorsed_by = actor
    grade.save(update_fields=["change_endorsed_by", "updated_at"])
    audit.record("grade_change.endorse", actor=actor, obj=grade, request=request)


def approve_change(*, actor, grade: Grade, request=None) -> GradeChange:
    if not grade.change_endorsed_by_id:
        raise ValidationError("The change must be endorsed by the Head of Department first.")
    if actor.pk in (grade.change_requested_by_id, grade.change_endorsed_by_id):
        raise ValidationError("You cannot approve a change you requested or endorsed.")
    change = GradeChange.objects.create(
        grade=grade,
        old_score=grade.score,
        new_score=grade.change_new_score,
        reason=grade.change_reason,
        requested_by_id=grade.change_requested_by_id,
        approved_by=actor,
    )
    audit.record(
        "grade_change.approve",
        actor=actor,
        obj=grade,
        request=request,
        details={"old": str(grade.score), "new": str(grade.change_new_score), "change": str(change.pk)},
    )
    grade.score = grade.change_new_score
    _clear_change(grade)
    return change


def reject_change(*, actor, grade: Grade, reason: str, request=None) -> None:
    if not grade.change_requested_by_id:
        raise ValidationError("There is no pending change.")
    if actor.pk == grade.change_requested_by_id:
        raise ValidationError("You cannot reject your own request; ask a colleague.")
    audit.record(
        "grade_change.reject",
        actor=actor,
        obj=grade,
        request=request,
        details={"proposed": str(grade.change_new_score), "reason": reason.strip()},
    )
    _clear_change(grade)


def _clear_change(grade: Grade) -> None:
    grade.change_new_score, grade.change_reason = None, ""
    grade.change_requested_by = grade.change_endorsed_by = None
    grade.save(
        update_fields=[
            "score",
            "change_new_score",
            "change_reason",
            "change_requested_by",
            "change_endorsed_by",
            "updated_at",
        ]
    )


def max_upload_note() -> str:
    return f"{settings.SENTINEL_MAX_UPLOAD_BYTES // (1024 * 1024)} MB"
