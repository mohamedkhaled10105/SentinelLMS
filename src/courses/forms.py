"""Forms for course administration. Explicit fields only; querysets are limited to the user's scope
by the views."""

from __future__ import annotations

from django import forms
from django.core.exceptions import ValidationError

from accounts.models import User
from organisation.models import AcademicTerm, Department

from .models import Course


class _Named(forms.ModelChoiceField):
    def label_from_instance(self, obj):
        if isinstance(obj, Course):
            return f"{obj.code}: {obj.title}"
        return f"{obj.name} ({obj.code})"


class CourseProposalForm(forms.Form):
    department = _Named(queryset=Department.objects.none())
    code = forms.RegexField(
        regex=r"^[A-Za-z]{2,6}[0-9]{3,5}[A-Za-z]{0,4}$", max_length=20, help_text="For example KH6100CMD."
    )
    title = forms.CharField(max_length=200)
    credits = forms.IntegerField(min_value=1, max_value=60, initial=20)
    description = forms.CharField(max_length=2000, required=False, widget=forms.Textarea(attrs={"rows": 3}))

    def __init__(self, *args, departments=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["department"].queryset = (
            departments if departments is not None else Department.objects.none()
        )


class OfferingForm(forms.Form):
    course = _Named(queryset=Course.objects.none(), help_text="Approved courses in your department.")
    term = _Named(queryset=AcademicTerm.objects.order_by("-start_date"))
    section = forms.RegexField(regex=r"^[A-Za-z0-9]{1,10}$", max_length=10, initial="A")

    def __init__(self, *args, courses=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["course"].queryset = courses if courses is not None else Course.objects.none()


class EnrolForm(forms.Form):
    university_id = forms.CharField(max_length=32, label="Student (university ID)")

    def clean_university_id(self):
        user = User.objects.filter(
            university_id=self.cleaned_data["university_id"].strip(), is_active=True
        ).first()
        if user is None:
            raise ValidationError("No active account with that university ID.")
        return user


class WithdrawForm(forms.Form):
    reason = forms.CharField(max_length=500)
