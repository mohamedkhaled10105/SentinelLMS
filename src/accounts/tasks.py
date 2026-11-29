"""Background e-mail (Celery). Sending is asynchronous so that, for example, a password-reset
request takes the same time whether or not the account exists (no account enumeration)."""

from __future__ import annotations

from celery import shared_task
from django.core.mail import send_mail
from django.template.loader import render_to_string

ALERTS = {
    "new_device": "New sign-in to your SentinelLMS account",
    "password_changed": "Your SentinelLMS password was changed",
    "mfa_enabled": "Two-step verification was set up on your SentinelLMS account",
    "recovery_codes_regenerated": "New SentinelLMS recovery codes were created",
    "recovery_code_used": "A SentinelLMS recovery code was used",
    "sessions_ended": "Other SentinelLMS sessions were signed out",
    "role_granted": "A privileged SentinelLMS role was added to your account",
    "malware_detected": "SentinelLMS blocked an infected upload",
    "breach_recorded": "Personal-data breach recorded: 72-hour clock started",
    "breach_deadline": "Breach notification deadline in less than 24 hours",
}


@shared_task(name="accounts.tasks.send_security_alert", acks_late=True)
def send_security_alert(email: str, name: str, kind: str, context: dict) -> None:
    body = render_to_string(f"accounts/email/{kind}.txt", {"name": name, **context})
    send_mail(ALERTS[kind], body, None, [email])


@shared_task(name="accounts.tasks.send_plain_email", acks_late=True)
def send_plain_email(email: str, subject: str, body: str) -> None:
    send_mail(subject, body, None, [email])
