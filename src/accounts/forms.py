"""Forms. Every form lists its fields explicitly (no ModelForm "__all__"), so nobody can post
extra fields such as is_active or mfa_enabled (proposal 5.2, mass assignment)."""

from __future__ import annotations

from django import forms
from django.contrib.auth.forms import PasswordResetForm

from .tasks import send_plain_email


class LoginForm(forms.Form):
    username = forms.CharField(
        label="University ID",
        max_length=32,
        widget=forms.TextInput(attrs={"autocomplete": "username", "autofocus": True, "spellcheck": "false"}),
    )
    password = forms.CharField(
        label="Password",
        max_length=256,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
    )


class CodeForm(forms.Form):
    code = forms.CharField(
        label="6-digit code",
        min_length=6,
        max_length=8,
        widget=forms.TextInput(
            attrs={
                "autocomplete": "one-time-code",
                "inputmode": "numeric",
                "pattern": "[0-9 ]*",
                "autofocus": True,
            }
        ),
    )


class RecoveryCodeForm(forms.Form):
    code = forms.CharField(
        label="Recovery code",
        min_length=10,
        max_length=16,
        widget=forms.TextInput(attrs={"autocomplete": "off", "spellcheck": "false", "autofocus": True}),
    )


class ConsentForm(forms.Form):
    accept = forms.BooleanField(
        required=True,
        label="I have read the privacy notice and agree to SentinelLMS processing my data as described.",
    )


class AsyncPasswordResetForm(PasswordResetForm):
    """Django's reset form, but the e-mail is queued to Celery instead of sent inline, so the
    response time is the same whether the address belongs to an account or not."""

    def send_mail(
        self,
        subject_template_name,
        email_template_name,
        context,
        from_email,
        to_email,
        html_email_template_name=None,
    ):
        from django.template import loader

        subject = "".join(loader.render_to_string(subject_template_name, context).splitlines())
        body = loader.render_to_string(email_template_name, context)
        send_plain_email.delay(to_email, subject, body)
