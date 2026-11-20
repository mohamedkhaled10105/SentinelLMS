"""Phase 2: login, MFA, lockout, sessions (proposal 5.2 and 7). Written as attacks."""

import time

import pytest
from django.core import mail
from django.test import Client, override_settings

from accounts.models import MFADevice, User
from accounts.tests.helpers import PW, code_for, device_of, get, is_logged_in, login, make_user, post
from audit.models import AuditLog, SecurityEvent
from privacy.models import Consent
from rbac.models import Role, UserRole

pytestmark = pytest.mark.django_db
GENERIC = b"Invalid university ID or password."


# --------------------------------------------------------------------------- password step
def test_login_page_is_csrf_protected_and_uses_autocomplete_hints():
    r = get(Client(), "/accounts/login/")
    assert r.status_code == 200
    assert b'name="csrfmiddlewaretoken"' in r.content
    assert b'autocomplete="current-password"' in r.content


def test_login_post_without_csrf_token_is_rejected():
    user = make_user()
    r = post(
        Client(enforce_csrf_checks=True), "/accounts/login/", {"username": user.university_id, "password": PW}
    )
    assert r.status_code == 403


def test_wrong_password_and_unknown_user_get_the_same_message():
    user = make_user()
    wrong = post(Client(), "/accounts/login/", {"username": user.university_id, "password": "nope-nope-nope"})
    unknown = post(Client(), "/accounts/login/", {"username": "NOBODY99", "password": "nope-nope-nope"})
    assert wrong.status_code == unknown.status_code == 200
    assert GENERIC in wrong.content and GENERIC in unknown.content


def test_failed_login_is_recorded_without_the_password():
    user = make_user()
    post(Client(), "/accounts/login/", {"username": user.university_id, "password": "Secret-Typo-123"})
    event = SecurityEvent.objects.get(event_type="login_failed")
    assert event.username_attempted == user.university_id
    entry = AuditLog.objects.get(action="auth.login", outcome="denied")
    assert "Secret-Typo-123" not in str(entry.details) and "Secret-Typo-123" not in str(event.details)
    assert User.objects.get(pk=user.pk).failed_logins == 1


def test_correct_password_alone_does_not_log_in_an_mfa_user():
    user = make_user()
    c = Client()
    r = post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    assert r["Location"] == "/accounts/mfa/verify/"
    assert not is_logged_in(c)
    assert get(c, "/accounts/security/").status_code == 302  # protected page still refuses


# --------------------------------------------------------------------------- brute force
def test_account_locks_after_five_failures_even_for_the_right_password():
    user = make_user()
    c = Client()
    for _ in range(4):
        assert (
            post(
                c, "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"}
            ).status_code
            == 200
        )
    assert (
        post(
            c, "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"}
        ).status_code
        == 429
    )
    r = post(Client(), "/accounts/login/", {"username": user.university_id, "password": PW})
    assert r.status_code == 429 and b"Too many attempts" in r.content
    assert User.objects.get(pk=user.pk).locked_until is not None
    assert SecurityEvent.objects.filter(event_type="lockout", username_attempted=user.university_id).exists()


def test_unknown_ids_lock_out_too_so_lockout_reveals_nothing():
    for _ in range(4):
        post(Client(), "/accounts/login/", {"username": "GHOST001", "password": "bad-guess-1234"})
    assert (
        post(Client(), "/accounts/login/", {"username": "GHOST001", "password": "x" * 12}).status_code == 429
    )


@override_settings(SENTINEL_IP_FAILURE_LIMIT=3)
def test_password_spraying_from_one_ip_is_throttled():
    users = [make_user() for _ in range(4)]
    for u in users[:3]:
        post(Client(), "/accounts/login/", {"username": u.university_id, "password": "Summer2026!!"})
    r = post(Client(), "/accounts/login/", {"username": users[3].university_id, "password": PW})
    assert r.status_code == 429


def test_helpdesk_unlock_clears_the_lockout():
    from accounts.services import unlock_account

    user = make_user()
    for _ in range(5):
        post(Client(), "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"})
    unlock_account(User.objects.get(pk=user.pk))
    assert login(Client(), user).status_code == 302
    assert AuditLog.objects.filter(action="account.unlock").exists()


# --------------------------------------------------------------------------- MFA step
def test_valid_code_logs_in_and_rotates_the_session_id():
    user = make_user()
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    before = c.session.session_key
    r = post(c, "/accounts/mfa/verify/", {"code": code_for(device_of(user).secret)})
    assert r.status_code == 302 and r["Location"] == "/"
    assert is_logged_in(c) and c.session.session_key != before
    assert AuditLog.objects.filter(action="auth.login", outcome="success", actor_id=user.pk).exists()


def test_a_code_cannot_be_replayed():
    user = make_user()
    secret = device_of(user).secret
    login(Client(), user)  # uses the current code
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    r = post(c, "/accounts/mfa/verify/", {"code": code_for(secret)})
    assert r.status_code == 200 and not is_logged_in(c)


def test_wrong_codes_are_recorded_and_throttled():
    user = make_user()
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    post(c, "/accounts/mfa/verify/", {"code": "000000"})
    r = post(c, "/accounts/mfa/verify/", {"code": code_for(device_of(user).secret)})  # right code, too soon
    assert b"Too many wrong codes" in r.content and not is_logged_in(c)
    assert SecurityEvent.objects.filter(event_type="mfa_failed", user=user).exists()


def test_half_finished_login_expires(settings):
    settings.SENTINEL_MFA_PENDING_SECONDS = 0
    user = make_user()
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    time.sleep(0.01)
    r = post(c, "/accounts/mfa/verify/", {"code": code_for(device_of(user).secret)})
    assert r["Location"] == "/accounts/login/" and not is_logged_in(c)


def test_recovery_code_works_exactly_once(django_capture_on_commit_callbacks):
    from accounts.mfa import generate_recovery_codes

    user = make_user()
    codes = generate_recovery_codes(user)
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    with django_capture_on_commit_callbacks(execute=True):
        r = post(c, "/accounts/mfa/recovery/", {"code": codes[0].lower()})
    assert r.status_code == 302 and is_logged_in(c)
    assert any("recovery code was used" in m.body for m in mail.outbox)
    c2 = Client()
    post(c2, "/accounts/login/", {"username": user.university_id, "password": PW})
    assert post(c2, "/accounts/mfa/recovery/", {"code": codes[0]}).status_code == 200
    assert not is_logged_in(c2)


def test_login_never_redirects_off_site():
    user = make_user()
    c = Client()
    post(c, "/accounts/login/?next=https://evil.example/", {"username": user.university_id, "password": PW})
    r = post(
        c, "/accounts/mfa/verify/?next=https://evil.example/", {"code": code_for(device_of(user).secret)}
    )
    assert r["Location"] == "/"


# --------------------------------------------------------------------------- first login
def test_first_login_requires_mfa_enrolment_then_privacy_consent(django_capture_on_commit_callbacks):
    user = make_user(mfa_device=False, consent=False)
    c = Client()
    r = post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    assert r["Location"] == "/accounts/mfa/setup/"
    # Nothing else is reachable until setup is finished.
    for url in ("/", "/accounts/security/", "/accounts/password/"):
        assert get(c, url)["Location"] == "/accounts/mfa/setup/"
    page = get(c, "/accounts/mfa/setup/")
    assert b"data:image/svg+xml;base64," in page.content
    secret = MFADevice.objects.get(user=user, confirmed=False).secret
    with django_capture_on_commit_callbacks(execute=True):
        done = post(c, "/accounts/mfa/setup/", {"code": code_for(secret)})
    assert done.status_code == 200 and done.content.count(b'<li class="col">') == 10
    assert User.objects.get(pk=user.pk).mfa_enabled
    assert any("Two-step verification was set up" in m.body for m in mail.outbox)
    assert get(c, "/")["Location"] == "/accounts/privacy/"
    assert post(c, "/accounts/privacy/", {"accept": "on"})["Location"] == "/"
    assert get(c, "/").status_code == 200
    assert Consent.objects.filter(user=user, withdrawn_at__isnull=True).exists()


def test_password_only_session_cannot_take_over_mfa_enrolled_elsewhere():
    user = make_user(mfa_device=False)
    attacker = Client()
    post(attacker, "/accounts/login/", {"username": user.university_id, "password": PW})
    # Meanwhile the real user finishes enrolment in their own session.
    MFADevice.objects.create(user=user, name="app", secret="JBSWY3DPEHPK3PXP", confirmed=True)
    r = get(attacker, "/accounts/mfa/setup/")
    assert r["Location"] == "/accounts/login/" and not is_logged_in(attacker)


# --------------------------------------------------------------------------- sessions
def test_staff_are_signed_out_after_30_idle_minutes():
    user = make_user()
    role = Role.objects.create(code="lecturer", name="Lecturer", requires_mfa=True, session_idle_minutes=30)
    UserRole.objects.create(user=user, role=role)
    c = Client()
    login(c, user)
    assert c.session["idle_limit"] == 30
    s = c.session
    s["last_activity"] = time.time() - 31 * 60
    s.save()
    r = get(c, "/accounts/security/")
    assert r["Location"] == "/accounts/login/" and not is_logged_in(c)


def test_students_get_60_idle_minutes():
    user = make_user()
    c = Client()
    login(c, user)
    s = c.session
    s["last_activity"] = time.time() - 31 * 60
    s.save()
    assert get(c, "/accounts/security/").status_code == 200


def test_user_can_see_and_end_other_sessions():
    user = make_user()
    laptop, phone = Client(), Client()
    login(laptop, user, step_offset=0)
    login(phone, user, step_offset=1)
    page = get(laptop, "/accounts/security/")
    assert page.content.count(b"list-group-item small") == 2 and b"this device" in page.content
    post(laptop, "/accounts/security/sessions/end-others/")
    assert get(phone, "/accounts/security/")["Location"].startswith("/accounts/login/")
    assert get(laptop, "/accounts/security/").status_code == 200


def test_logout_needs_post_and_ends_the_session():
    user = make_user()
    c = Client()
    login(c, user)
    assert get(c, "/accounts/logout/").status_code == 405
    post(c, "/accounts/logout/")
    assert not is_logged_in(c)


def test_session_cookie_is_host_prefixed_secure_and_httponly():
    user = make_user()
    c = Client()
    login(c, user)
    cookie = c.cookies["__Host-sessionid"]
    assert cookie["secure"] and cookie["httponly"] and cookie["path"] == "/"


def test_new_device_triggers_an_email_but_a_known_device_does_not(django_capture_on_commit_callbacks):
    user = make_user()
    laptop = Client()
    with django_capture_on_commit_callbacks(execute=True):
        login(laptop, user, step_offset=-1)  # first device ever: no alert
    post(laptop, "/accounts/logout/")
    with django_capture_on_commit_callbacks(execute=True):
        login(laptop, user, step_offset=0)  # same browser (cookie): no alert
    assert not any("haven't seen before" in m.body for m in mail.outbox)
    with django_capture_on_commit_callbacks(execute=True):
        login(Client(), user, step_offset=1)  # new browser
    assert any("haven't seen before" in m.body for m in mail.outbox)
    assert SecurityEvent.objects.filter(event_type="new_device", user=user).exists()


# --------------------------------------------------------------------------- extra hardening checks
def test_successful_login_resets_the_failure_counter():
    user = make_user()
    for _ in range(4):
        post(Client(), "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"})
    login(Client(), user)
    for _ in range(4):  # would be the 8th failure overall, but the counter restarted
        r = post(Client(), "/accounts/login/", {"username": user.university_id, "password": "bad-guess-1234"})
    assert r.status_code == 200
    assert User.objects.get(pk=user.pk).failed_logins == 4


def test_deactivated_account_gets_the_generic_error():
    user = make_user()
    User.objects.filter(pk=user.pk).update(is_active=False)
    r = post(Client(), "/accounts/login/", {"username": user.university_id, "password": PW})
    assert r.status_code == 200 and GENERIC in r.content


def test_authenticated_pages_are_never_cached():
    user = make_user()
    c = Client()
    login(c, user)
    assert "no-store" in get(c, "/accounts/security/")["Cache-Control"]


def test_mfa_setup_page_is_not_cached_and_qr_names_the_account():
    from accounts import mfa as mfa_mod

    user = make_user(mfa_device=False)
    c = Client()
    post(c, "/accounts/login/", {"username": user.university_id, "password": PW})
    r = get(c, "/accounts/mfa/setup/")
    assert "no-store" in r["Cache-Control"] or "no-cache" in r["Cache-Control"]
    secret = MFADevice.objects.get(user=user, confirmed=False).secret
    uri = mfa_mod.provisioning_uri(user, secret)
    assert (
        uri.startswith("otpauth://totp/SentinelLMS%3A" + user.university_id) and "issuer=SentinelLMS" in uri
    )


def test_new_recovery_codes_need_a_current_authenticator_code():
    from accounts.models import RecoveryCode

    user = make_user()
    c = Client()
    login(c, user, step_offset=0)
    assert post(c, "/accounts/mfa/recovery-codes/", {"code": "123456"}).status_code == 200
    assert not RecoveryCode.objects.filter(user=user).exists()
    time.sleep(1.1)  # let the 1-second throttle from the wrong code pass
    r = post(c, "/accounts/mfa/recovery-codes/", {"code": code_for(device_of(user).secret, 1)})
    assert r.content.count(b'<li class="col">') == 10
    assert RecoveryCode.objects.filter(user=user, used_at__isnull=True).count() == 10


def test_sessions_page_never_shows_raw_session_ids():
    user = make_user()
    c = Client()
    login(c, user)
    assert c.session.session_key.encode() not in get(c, "/accounts/security/").content


def test_device_cookie_is_host_prefixed_and_httponly():
    user = make_user()
    c = Client()
    login(c, user)
    cookie = c.cookies["__Host-device"]
    assert cookie["secure"] and cookie["httponly"] and cookie["samesite"] == "Lax"


def test_signed_in_user_visiting_login_goes_home():
    user = make_user()
    c = Client()
    login(c, user)
    assert get(c, "/accounts/login/")["Location"] == "/"


def test_consent_is_recorded_in_the_audit_log():
    user = make_user(consent=False)
    c = Client()
    login(c, user)
    post(c, "/accounts/privacy/", {"accept": "on"})
    entry = AuditLog.objects.get(action="privacy.consent_given", actor_id=user.pk)
    assert entry.details["policy_version"] and entry.details["purpose"] == "core_lms"


def test_security_page_shows_readable_utc_dates():
    import re

    user = make_user()
    login(Client(), user, step_offset=0)
    c = Client()
    login(c, user, step_offset=1)  # second login, so "previous sign-in" has a value
    html = get(c, "/accounts/security/").content.decode()
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}", html)  # no raw ISO timestamps
    assert re.search(r"\d{1,2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2} UTC", html)
