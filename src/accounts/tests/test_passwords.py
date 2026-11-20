"""Phase 2: password policy, breached-password check, reset, change and invitations."""

import hashlib
import io
import re
from datetime import timedelta
from unittest import mock

import pytest
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client, override_settings
from django.utils import timezone

from accounts import validators
from accounts.models import User
from accounts.tests.helpers import PW, get, is_logged_in, login, make_user, post
from audit.models import AuditLog

pytestmark = pytest.mark.django_db
NEW_PW = "a brand new passphrase 2026"
LINK = re.compile(r"https://testserver(/accounts/password-reset/[^/\s]+/[^/\s]+/)")


# --------------------------------------------------------------------------- policy
def test_minimum_length_is_12():
    with pytest.raises(ValidationError, match="at least 12"):
        validate_password("Short-pw-11")


def _fake_hibp(body: str, seen: list):
    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(request, timeout):
        seen.append(request)
        return Resp(body.encode())

    return fake_urlopen


def test_hibp_check_sends_only_a_5_character_hash_prefix():
    password = "P@ssw0rd123456"
    digest = hashlib.sha1(password.encode()).hexdigest().upper()  # noqa: S324
    seen = []
    body = f"0000000000000000000000000000000000A:0\r\n{digest[5:]}:42\r\n"
    with mock.patch("urllib.request.urlopen", _fake_hibp(body, seen)):
        assert validators.pwned_count(password) == 42
    url = seen[0].full_url
    assert url.endswith("/range/" + digest[:5])
    assert password not in url and digest[5:] not in url
    assert seen[0].get_header("Add-padding") == "true"


@override_settings(SENTINEL_HIBP_ENABLED=True)
def test_breached_password_is_refused():
    with (
        mock.patch("accounts.validators.pwned_count", return_value=3),
        pytest.raises(ValidationError, match="breach"),
    ):
        validate_password("this-one-was-leaked-somewhere")


@override_settings(SENTINEL_HIBP_ENABLED=True)
def test_hibp_outage_fails_open_and_is_logged(caplog):
    with mock.patch("urllib.request.urlopen", side_effect=OSError("down")):
        validate_password("a perfectly fine passphrase")
    assert "hibp_unavailable" in caplog.text


def test_last_five_passwords_cannot_be_reused():
    user = make_user()
    with pytest.raises(ValidationError, match="reuse"):
        validate_password(PW, user)  # current password
    history = [f"history passphrase number {i}" for i in range(6)]
    for p in history:
        user.set_password(p)
        user.save()
    with pytest.raises(ValidationError, match="reuse"):
        validate_password(history[1], user)  # 5th most recent: still blocked
    validate_password(PW, user)  # 7 changes ago: allowed again


# --------------------------------------------------------------------------- reset
def _request_reset(email):
    return post(Client(), "/accounts/password-reset/", {"email": email})


def test_reset_page_says_the_same_thing_for_unknown_addresses():
    user = make_user()
    known = _request_reset(user.email)
    unknown = _request_reset("nobody@example.edu")
    assert known.status_code == unknown.status_code == 302
    assert known["Location"] == unknown["Location"]
    assert len(mail.outbox) == 1 and mail.outbox[0].to == [user.email]


def _reset_link(user) -> str:
    _request_reset(user.email)
    return LINK.search(mail.outbox[-1].body).group(1)


def _use_link(client, link, password=NEW_PW):
    r = get(client, link)  # Django swaps the token for a session marker, then redirects
    assert r.status_code == 302, r
    return post(client, r["Location"], {"new_password1": password, "new_password2": password})


def test_reset_link_works_once_and_ends_every_session(django_capture_on_commit_callbacks):
    user = make_user()
    other = Client()
    login(other, user)
    link = _reset_link(user)
    with django_capture_on_commit_callbacks(execute=True):
        r = _use_link(Client(), link)
    assert r["Location"] == "/accounts/password-reset/complete/"
    assert get(other, "/accounts/security/")["Location"].startswith("/accounts/login/")
    assert User.objects.get(pk=user.pk).check_password(NEW_PW)
    assert any("was reset" in m.body for m in mail.outbox)
    assert b"invalid or has expired" in get(Client(), link).content  # single use


def test_reset_link_expires_after_30_minutes():
    user = make_user()
    link = _reset_link(user)
    later = timezone.now().replace(tzinfo=None) + timedelta(minutes=31)
    with mock.patch.object(PasswordResetTokenGenerator, "_now", return_value=later):
        r = get(Client(), link)
    assert b"invalid or has expired" in r.content


def test_reset_clears_a_lockout():
    user = make_user()
    for _ in range(5):
        post(Client(), "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"})
    _use_link(Client(), _reset_link(user))
    assert User.objects.get(pk=user.pk).locked_until is None
    assert login(Client(), user, password=NEW_PW).status_code == 302


def test_reset_link_uses_only_allowed_hosts():
    """Host-header poisoning: a forged Host must not end up in the e-mailed link."""
    user = make_user()
    r = Client().post(
        "/accounts/password-reset/", {"email": user.email}, secure=True, HTTP_HOST="evil.example"
    )
    assert r.status_code == 400 and not mail.outbox


# --------------------------------------------------------------------------- change
def test_change_needs_the_old_password_and_signs_out_other_sessions():
    user = make_user()
    me, other = Client(), Client()
    login(me, user, step_offset=0)
    login(other, user, step_offset=1)
    bad = post(
        me,
        "/accounts/password/",
        {"old_password": "wrong-wrong-wrong", "new_password1": NEW_PW, "new_password2": NEW_PW},
    )
    assert bad.status_code == 200
    ok = post(
        me, "/accounts/password/", {"old_password": PW, "new_password1": NEW_PW, "new_password2": NEW_PW}
    )
    assert ok["Location"] == "/accounts/security/"
    assert is_logged_in(me) and get(me, "/accounts/security/").status_code == 200
    assert get(other, "/accounts/security/")["Location"].startswith("/accounts/login/")
    assert AuditLog.objects.filter(action="auth.password_change", actor_id=user.pk).exists()


# --------------------------------------------------------------------------- invitation (first login)
def test_invitation_creates_an_account_without_a_password(django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        call_command(
            "invite_user",
            "S2026001",
            email="new.student@example.edu",
            name="New Student",
            base_url="https://testserver",
            stdout=io.StringIO(),
        )
    user = User.objects.get(university_id="S2026001")
    assert not user.has_usable_password()
    link = LINK.search(mail.outbox[-1].body).group(1)
    assert "expires in 30 minutes" in mail.outbox[-1].body
    _use_link(Client(), link)
    c = Client()
    r = post(c, "/accounts/login/", {"username": "S2026001", "password": NEW_PW})
    assert r["Location"] == "/accounts/mfa/setup/"  # next: enrol MFA, then the privacy notice
