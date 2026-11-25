"""Helpers for the identity tests."""

from __future__ import annotations

import itertools

from django.conf import settings
from django.utils import timezone
from django_otp.oath import totp

from accounts import mfa
from accounts.models import MFADevice, User
from privacy.models import Consent

PW = "correct horse battery staple 42"
HTTPS = {"secure": True, "headers": {"X-Forwarded-Proto": "https"}}
_seq = itertools.count(1)


def get(client, url, **kw):
    return client.get(url, **HTTPS, **kw)


def post(client, url, data=None, **kw):
    return client.post(url, data or {}, **HTTPS, **kw)


def make_user(*, mfa_device=True, consent=True, password=PW, **extra) -> User:
    i = next(_seq)
    extra.setdefault("name", f"Test User {i}")
    user = User.objects.create_user(f"T{i:06d}", f"t{i}@example.edu", password, **extra)
    if mfa_device:
        MFADevice.objects.create(user=user, name="app", secret=mfa.new_secret(), confirmed=True)
        User.objects.filter(pk=user.pk).update(mfa_enabled=True)
        user.mfa_enabled = True  # keep the returned object in step with the database
    if consent:
        Consent.objects.create(
            user=user,
            policy_version=settings.PRIVACY_NOTICE_VERSION,
            purpose="core_lms",
            given_at=timezone.now(),
        )
    return user


def code_for(secret: str, step_offset: int = 0) -> str:
    return f"{totp(mfa._key(secret), step=30, t0=0, digits=6, drift=step_offset):06d}"


def device_of(user) -> MFADevice:
    return MFADevice.objects.get(user=user, confirmed=True)


def login(client, user, *, step_offset: int = 0, password: str = PW):
    """Full login: password, then the TOTP code for the given time-step offset."""
    r = post(client, "/accounts/login/", {"username": user.university_id, "password": password})
    assert r.status_code == 302 and r["Location"] == "/accounts/mfa/verify/", r
    return post(client, "/accounts/mfa/verify/", {"code": code_for(device_of(user).secret, step_offset)})


def is_logged_in(client) -> bool:
    return "_auth_user_id" in client.session
