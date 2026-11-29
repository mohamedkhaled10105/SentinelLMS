"""Assessment group (proposal Section 3): assignments, submissions, quizzes, quiz_questions,
quiz_attempts, grades, grade_changes.

Integrity rules enforced in the database itself, not only in views:
* scores are never negative; weights are 0-100 %;
* a grade is for exactly one assignment *or* one quiz, and moves draft -> released -> locked;
* grade_changes is append-only: the app role cannot UPDATE/DELETE it and a trigger blocks
  changes even from the owner (migration 0002).
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel, SoftDeleteModel

SCORE = {"max_digits": 6, "decimal_places": 2}


class GradeSheet(models.Model):
    """The grade sheet of one assessment item (Phase 6): the Head of Department approves it and the
    Examinations Officer locks it. Stored on the item itself, so no extra table is needed."""

    sheet_approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    sheet_approved_at = models.DateTimeField(null=True, blank=True)
    sheet_locked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    sheet_locked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        abstract = True

    @property
    def is_locked(self) -> bool:
        return self.sheet_locked_at is not None


class Assignment(GradeSheet, SoftDeleteModel):
    offering = models.ForeignKey(
        "courses.CourseOffering", on_delete=models.PROTECT, related_name="assignments"
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    max_score = models.DecimalField(**SCORE)
    weight = models.DecimalField(max_digits=5, decimal_places=2)  # % of the final mark
    due_at = models.DateTimeField()
    late_until = models.DateTimeField(null=True, blank=True)  # late submissions accepted (flagged) until

    class Meta:
        db_table = "assignments"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(max_score__gt=0), name="assignments_max_score_positive"
            ),
            models.CheckConstraint(
                condition=models.Q(weight__gte=0, weight__lte=100), name="assignments_weight_range"
            ),
            models.CheckConstraint(
                condition=models.Q(late_until__isnull=True) | models.Q(late_until__gte=models.F("due_at")),
                name="assignments_late_after_due",
            ),
        ]

    def __str__(self) -> str:
        return self.title


class Submission(SoftDeleteModel):
    assignment = models.ForeignKey(Assignment, on_delete=models.PROTECT, related_name="submissions")
    student = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="submissions"
    )
    file = models.ForeignKey("content.StoredFile", on_delete=models.PROTECT, related_name="+")
    submitted_at = models.DateTimeField()  # set by the server, never from the form
    is_late = models.BooleanField(default=False)
    sha256 = models.CharField(max_length=64)  # proves the file was not changed after the deadline

    class Meta:
        db_table = "submissions"
        constraints = [
            models.UniqueConstraint(
                fields=["assignment", "student"],
                condition=models.Q(deleted_at__isnull=True),
                name="submissions_one_per_student",
            ),
            models.CheckConstraint(
                condition=models.Q(sha256__regex=r"^[0-9a-f]{64}$"), name="submissions_sha256_hex"
            ),
        ]


class Quiz(GradeSheet, SoftDeleteModel):
    offering = models.ForeignKey("courses.CourseOffering", on_delete=models.PROTECT, related_name="quizzes")
    title = models.CharField(max_length=200)
    opens_at = models.DateTimeField()
    closes_at = models.DateTimeField()
    time_limit_minutes = models.PositiveSmallIntegerField()
    max_attempts = models.PositiveSmallIntegerField(default=1)
    max_score = models.DecimalField(**SCORE)
    weight = models.DecimalField(max_digits=5, decimal_places=2)

    class Meta:
        db_table = "quizzes"
        verbose_name_plural = "quizzes"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(closes_at__gt=models.F("opens_at")), name="quizzes_window_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(time_limit_minutes__gte=1, time_limit_minutes__lte=600),
                name="quizzes_time_limit",
            ),
            models.CheckConstraint(condition=models.Q(max_attempts__gte=1), name="quizzes_attempts_positive"),
            models.CheckConstraint(condition=models.Q(max_score__gt=0), name="quizzes_max_score_positive"),
            models.CheckConstraint(
                condition=models.Q(weight__gte=0, weight__lte=100), name="quizzes_weight_range"
            ),
        ]

    def __str__(self) -> str:
        return self.title


class QuizQuestionType(models.TextChoices):
    SINGLE = "single", "Single choice"
    MULTIPLE = "multiple", "Multiple choice"
    SHORT = "short", "Short answer"


class QuizQuestion(BaseModel):
    """`correct_answer` never leaves the server: question views serialise only text/options."""

    Type = QuizQuestionType

    quiz = models.ForeignKey(Quiz, on_delete=models.CASCADE, related_name="questions")
    position = models.PositiveSmallIntegerField()
    type = models.CharField(max_length=10, choices=Type.choices)
    text = models.TextField()
    options = models.JSONField(default=list, blank=True)
    correct_answer = models.JSONField()
    points = models.DecimalField(**SCORE, default=1)

    class Meta:
        db_table = "quiz_questions"
        ordering = ["position"]
        constraints = [
            models.UniqueConstraint(fields=["quiz", "position"], name="quiz_questions_unique_position"),
            models.CheckConstraint(
                condition=models.Q(type__in=QuizQuestionType.values), name="quiz_questions_type_valid"
            ),
            models.CheckConstraint(condition=models.Q(points__gt=0), name="quiz_questions_points_positive"),
        ]


class QuizAttempt(SoftDeleteModel):
    quiz = models.ForeignKey(Quiz, on_delete=models.PROTECT, related_name="attempts")
    student = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="quiz_attempts"
    )
    attempt_number = models.PositiveSmallIntegerField(default=1)
    started_at = models.DateTimeField()
    deadline_at = models.DateTimeField()  # server-side timer: answers after this are rejected
    submitted_at = models.DateTimeField(null=True, blank=True)
    answers = models.JSONField(default=dict, blank=True)
    score = models.DecimalField(**SCORE, null=True, blank=True)

    class Meta:
        db_table = "quiz_attempts"
        constraints = [
            models.UniqueConstraint(
                fields=["quiz", "student", "attempt_number"],
                condition=models.Q(deleted_at__isnull=True),
                name="quiz_attempts_unique_number",
            ),
            models.CheckConstraint(
                condition=models.Q(deadline_at__gt=models.F("started_at")),
                name="quiz_attempts_deadline_valid",
            ),
            models.CheckConstraint(
                condition=models.Q(score__isnull=True) | models.Q(score__gte=0),
                name="quiz_attempts_score_non_negative",
            ),
        ]


class GradeStatus(models.TextChoices):
    DRAFT = "draft", "Draft"  # TA or lecturer is marking; invisible to the student
    RELEASED = "released", "Released"  # lecturer released it; student can see it
    LOCKED = "locked", "Locked"  # final; changes only via an approved grade_change


class Grade(SoftDeleteModel):
    Status = GradeStatus

    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="grades")
    assignment = models.ForeignKey(
        Assignment, on_delete=models.PROTECT, null=True, blank=True, related_name="grades"
    )
    quiz = models.ForeignKey(Quiz, on_delete=models.PROTECT, null=True, blank=True, related_name="grades")
    score = models.DecimalField(**SCORE)
    feedback = models.TextField(blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.DRAFT)
    graded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    released_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    released_at = models.DateTimeField(null=True, blank=True)
    locked_at = models.DateTimeField(null=True, blank=True)
    # A pending change to a LOCKED grade (proposal 2.4): the Lecturer requests, the Head of
    # Department endorses, the Registrar approves. Only the approved change is written to the
    # insert-only grade_changes history; until then it waits here.
    change_new_score = models.DecimalField(**SCORE, null=True, blank=True)
    change_reason = models.TextField(blank=True)
    change_requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    change_endorsed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "grades"
        constraints = [
            models.CheckConstraint(condition=models.Q(score__gte=0), name="grades_score_non_negative"),
            models.CheckConstraint(
                condition=models.Q(status__in=GradeStatus.values), name="grades_status_valid"
            ),
            # Exactly one assessed item.
            models.CheckConstraint(
                condition=(
                    models.Q(assignment__isnull=False, quiz__isnull=True)
                    | models.Q(assignment__isnull=True, quiz__isnull=False)
                ),
                name="grades_one_item",
            ),
            # A released or locked grade records who released it and when.
            models.CheckConstraint(
                condition=models.Q(status="draft")
                | models.Q(released_by__isnull=False, released_at__isnull=False),
                name="grades_release_recorded",
            ),
            models.CheckConstraint(
                condition=~models.Q(status="locked") | models.Q(locked_at__isnull=False),
                name="grades_lock_recorded",
            ),
            # Change requests exist only for locked grades, and nobody endorses their own request.
            models.CheckConstraint(
                condition=models.Q(change_requested_by__isnull=True) | models.Q(status="locked"),
                name="grades_change_only_when_locked",
            ),
            models.CheckConstraint(
                condition=models.Q(change_endorsed_by__isnull=True)
                | ~models.Q(change_endorsed_by=models.F("change_requested_by")),
                name="grades_no_self_endorsement",
            ),
            models.UniqueConstraint(
                fields=["student", "assignment"],
                condition=models.Q(deleted_at__isnull=True, assignment__isnull=False),
                name="grades_unique_assignment",
            ),
            models.UniqueConstraint(
                fields=["student", "quiz"],
                condition=models.Q(deleted_at__isnull=True, quiz__isnull=False),
                name="grades_unique_quiz",
            ),
        ]


class GradeChange(BaseModel):
    """Permanent history of every change to a grade (insert-only)."""

    grade = models.ForeignKey(Grade, on_delete=models.PROTECT, related_name="changes")
    old_score = models.DecimalField(**SCORE)
    new_score = models.DecimalField(**SCORE)
    reason = models.TextField()
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "grade_changes"
        ordering = ["created_at"]
        constraints = [
            models.CheckConstraint(condition=~models.Q(reason=""), name="grade_changes_reason_required"),
            models.CheckConstraint(
                condition=models.Q(new_score__gte=0, old_score__gte=0),
                name="grade_changes_scores_non_negative",
            ),
            # Separation of duties: nobody approves their own change.
            models.CheckConstraint(
                condition=models.Q(approved_by__isnull=True)
                | ~models.Q(approved_by=models.F("requested_by")),
                name="grade_changes_no_self_approval",
            ),
        ]


class ExamSessionKind(models.TextChoices):
    EXAM = "exam", "Examination"
    RESIT = "resit", "Resit"


class ExamSession(BaseModel):
    """Exam timetable and resit periods (Examinations Officer, proposal 2.2). Added in Phase 9;
    the proposal's 36 tables had no place for the timetable."""

    Kind = ExamSessionKind

    offering = models.ForeignKey(
        "courses.CourseOffering", on_delete=models.PROTECT, related_name="exam_sessions"
    )
    kind = models.CharField(max_length=5, choices=Kind.choices, default=Kind.EXAM)
    starts_at = models.DateTimeField()
    ends_at = models.DateTimeField()
    room = models.CharField(max_length=50)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")

    class Meta:
        db_table = "exam_sessions"
        ordering = ["starts_at"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(ends_at__gt=models.F("starts_at")), name="exam_ends_after_start"
            ),
            models.CheckConstraint(
                condition=models.Q(kind__in=ExamSessionKind.values), name="exam_kind_valid"
            ),
        ]
