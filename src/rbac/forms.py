"""Forms for role management and the staff consoles. Explicit fields only."""

from __future__ import annotations

from django import forms
from django.core.exceptions import ValidationError

from accounts.models import User

from . import catalogue
from .services import ScopeRef

SCOPE_CHOICES = [
    (catalogue.GLOBAL, "Whole university"),
    (catalogue.FACULTY, "Faculty (code)"),
    (catalogue.DEPARTMENT, "Department (code)"),
    (catalogue.PROGRAMME, "Programme (code)"),
    (catalogue.OFFERING, "Course offering (ID)"),
    (catalogue.STUDENT, "Person (university ID)"),
]


def _user(university_id: str) -> User:
    user = User.objects.filter(university_id=university_id.strip(), is_active=True).first()
    if user is None:
        raise ValidationError("No active account with that university ID.")
    return user


class GrantForm(forms.Form):
    university_id = forms.CharField(max_length=32, label="Person (university ID)")
    role = forms.ChoiceField(choices=[(r.code, r.name) for r in catalogue.ROLES])
    scope_type = forms.ChoiceField(choices=SCOPE_CHOICES, label="Scope")
    scope_ref = forms.CharField(
        max_length=64,
        required=False,
        label="Scope reference",
        help_text="Faculty/department/programme code, offering ID, or university ID. Leave empty for "
        "'Whole university', and for Student / Staff (they are always scoped to the person).",
    )
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 2}))
    expires_at = forms.DateField(
        required=False, label="Expires on (optional)", widget=forms.DateInput(attrs={"type": "date"})
    )

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        user = _user(data["university_id"])
        data["user"] = user
        role, scope_type, ref = data["role"], data["scope_type"], (data.get("scope_ref") or "").strip()
        if role in catalogue.SELF_SCOPED:
            data["scope"] = ScopeRef(catalogue.STUDENT, user.pk)
            return data
        data["scope"] = ScopeRef(scope_type, self._resolve(scope_type, ref))
        return data

    @staticmethod
    def _resolve(scope_type: str, ref: str):
        from courses.models import CourseOffering
        from organisation.models import Department, Faculty, Programme

        if scope_type == catalogue.GLOBAL:
            return None
        if not ref:
            raise ValidationError("This scope needs a reference.")
        lookup = {
            catalogue.FACULTY: lambda: Faculty.objects.filter(code=ref).values_list("pk", flat=True).first(),
            catalogue.DEPARTMENT: lambda: (
                Department.objects.filter(code=ref).values_list("pk", flat=True).first()
            ),
            catalogue.PROGRAMME: lambda: (
                Programme.objects.filter(code=ref).values_list("pk", flat=True).first()
            ),
            catalogue.OFFERING: lambda: (
                CourseOffering.objects.filter(pk=ref).values_list("pk", flat=True).first()
                if _is_uuid(ref)
                else None
            ),
            catalogue.STUDENT: lambda: (
                User.objects.filter(university_id=ref).values_list("pk", flat=True).first()
            ),
        }[scope_type]
        pk = lookup()
        if pk is None:
            raise ValidationError("Nothing matches that scope reference.")
        return pk


def _is_uuid(value: str) -> bool:
    import uuid

    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


class ReasonForm(forms.Form):
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 2}))


class LookupForm(forms.Form):
    university_id = forms.CharField(max_length=32, label="University ID")


class HelpdeskActionForm(forms.Form):
    ACTIONS = [
        ("unlock", "Unlock account"),
        ("send_reset", "Send password-reset / activation link"),
        ("reset_mfa", "Reset two-step verification"),
    ]
    university_id = forms.CharField(max_length=32, widget=forms.HiddenInput)
    action = forms.ChoiceField(choices=ACTIONS)
    identity_checked = forms.BooleanField(
        required=False,
        label="I have verified this person's identity (photo ID in person, or a call-back "
        "to the number held by the university)",
    )
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 2}))

    def clean(self):
        data = super().clean()
        if data.get("action") == "reset_mfa" and not data.get("identity_checked"):
            raise ValidationError("An identity check is required before resetting two-step verification.")
        return data


class SecurityActionForm(forms.Form):
    ACTIONS = [("lock", "Lock account (until the helpdesk unlocks it)"), ("force_logout", "End all sessions")]
    university_id = forms.CharField(max_length=32, label="University ID")
    action = forms.ChoiceField(choices=ACTIONS)
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 2}))


class AwarenessForm(forms.Form):
    confirm = forms.BooleanField(required=True, label="I have read and understood this guidance.")
