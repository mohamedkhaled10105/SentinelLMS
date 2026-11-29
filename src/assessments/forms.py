"""Forms for assessments and grading. Explicit fields only; time stamps and states are never form
fields (they are set by the server)."""

from __future__ import annotations

from django import forms
from django.core.exceptions import ValidationError

from content.uploads import ALLOWED_EXTENSIONS

from .models import Assignment, Quiz, QuizQuestion

DT = {"widget": forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")}


class AssignmentForm(forms.ModelForm):
    due_at = forms.DateTimeField(label="Due (UTC)", **DT)
    late_until = forms.DateTimeField(
        label="Accept late submissions until (UTC, optional)",
        required=False,
        **DT,
        help_text="Late submissions are accepted and flagged until this time; after it, submissions close.",
    )

    class Meta:
        model = Assignment
        fields = ["title", "description", "max_score", "weight", "due_at", "late_until"]
        labels = {"description": "Brief", "weight": "Weight (% of the final mark)"}
        widgets = {"description": forms.Textarea(attrs={"rows": 4})}

    def clean(self):
        data = super().clean()
        if data.get("late_until") and data.get("due_at") and data["late_until"] < data["due_at"]:
            self.add_error("late_until", "The late deadline cannot be before the due date.")
        return data


class SubmissionForm(forms.Form):
    upload = forms.FileField(
        label="Your file",
        help_text=f"Up to 25 MB. Allowed: {', '.join(ALLOWED_EXTENSIONS)}. Scanned for malware.",
        widget=forms.ClearableFileInput(attrs={"accept": ",".join(ALLOWED_EXTENSIONS)}),
    )


class ReceiptForm(forms.Form):
    token = forms.CharField(label="Receipt code", widget=forms.Textarea(attrs={"rows": 3}), max_length=2000)


class QuizForm(forms.ModelForm):
    opens_at = forms.DateTimeField(label="Opens (UTC)", **DT)
    closes_at = forms.DateTimeField(label="Closes (UTC)", **DT)

    class Meta:
        model = Quiz
        fields = [
            "title",
            "opens_at",
            "closes_at",
            "time_limit_minutes",
            "max_attempts",
            "max_score",
            "weight",
        ]
        labels = {"weight": "Weight (% of the final mark)", "time_limit_minutes": "Time limit (minutes)"}

    def clean(self):
        data = super().clean()
        if data.get("opens_at") and data.get("closes_at") and data["closes_at"] <= data["opens_at"]:
            self.add_error("closes_at", "The quiz must close after it opens.")
        return data


class QuestionForm(forms.Form):
    type = forms.ChoiceField(choices=QuizQuestion.Type.choices)
    text = forms.CharField(label="Question", widget=forms.Textarea(attrs={"rows": 2}), max_length=2000)
    options = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 4}),
        max_length=2000,
        help_text="Choice questions: one option per line.",
    )
    correct = forms.CharField(
        label="Correct answer",
        max_length=500,
        help_text="Single choice: the option number (e.g. 2). Multiple choice: numbers separated by commas "
        "(e.g. 1,3). Short answer: accepted answers separated by | (e.g. XSS|cross-site scripting).",
    )
    points = forms.DecimalField(min_value=0.01, max_digits=6, decimal_places=2, initial=1)

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        options = [o.strip() for o in (data.get("options") or "").splitlines() if o.strip()]
        kind, correct = data["type"], data["correct"].strip()
        if kind in (QuizQuestion.Type.SINGLE, QuizQuestion.Type.MULTIPLE):
            if len(options) < 2:
                raise ValidationError("Choice questions need at least two options.")
            try:
                numbers = sorted({int(x) for x in correct.split(",") if x.strip()})
            except ValueError:
                raise ValidationError("Give the correct option number(s).") from None
            if not numbers or any(n < 1 or n > len(options) for n in numbers):
                raise ValidationError("Correct option number out of range.")
            if kind == QuizQuestion.Type.SINGLE and len(numbers) != 1:
                raise ValidationError("A single-choice question has exactly one correct option.")
            data["correct_answer"] = (
                str(numbers[0]) if kind == QuizQuestion.Type.SINGLE else [str(n) for n in numbers]
            )
        else:
            accepted = [a.strip() for a in correct.split("|") if a.strip()]
            if not accepted:
                raise ValidationError("Give at least one accepted answer.")
            options, data["correct_answer"] = [], accepted
        data["option_list"] = options
        return data


class GradeForm(forms.Form):
    score = forms.DecimalField(min_value=0, max_digits=6, decimal_places=2)
    feedback = forms.CharField(required=False, max_length=5000, widget=forms.Textarea(attrs={"rows": 2}))
    reason = forms.CharField(
        required=False, max_length=500, label="Reason (required when changing a released grade)"
    )


class ChangeRequestForm(forms.Form):
    new_score = forms.DecimalField(min_value=0, max_digits=6, decimal_places=2, label="Corrected score")
    reason = forms.CharField(max_length=500)


class ReasonForm(forms.Form):
    reason = forms.CharField(max_length=500)
