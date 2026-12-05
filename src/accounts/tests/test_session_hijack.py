"""Session hijacking: a stolen session cookie replayed from a second browser (SRS M06, test T-32).

The victim signs in normally (password + TOTP). The attacker's browser gets only a copy of the
victim's __Host-sessionid cookie, as if it had been stolen. A stolen cookie works while the
session is alive (that is why it is HttpOnly and Secure); these tests prove that each way of
ending the session on the server makes the stolen copy useless at once.
"""

import pytest
from django.test import Client

from accounts.tests.helpers import PW, code_for, device_of, get, is_logged_in, login, make_user, post
from audit.models import AuditLog

pytestmark = pytest.mark.django_db
COOKIE = "__Host-sessionid"
NEW_PW = "a different long passphrase 77"


def _steal(victim: Client) -> Client:
    """Copy only the session cookie into a fresh browser, as an attacker would."""
    attacker = Client()
    attacker.cookies[COOKIE] = victim.cookies[COOKIE].value
    return attacker


def _refused(client: Client) -> bool:
    r = get(client, "/accounts/security/")
    return r.status_code == 302 and r["Location"].startswith("/accounts/login/")


def test_stolen_cookie_is_dangerous_while_the_session_is_alive():
    victim = Client()
    login(victim, make_user())
    attacker = _steal(victim)
    assert get(attacker, "/accounts/security/").status_code == 200  # the risk the controls below close


def test_stolen_cookie_is_refused_after_the_victim_signs_out():
    victim = Client()
    login(victim, make_user())
    attacker = _steal(victim)
    post(victim, "/accounts/logout/")
    assert _refused(attacker)


def test_stolen_cookie_is_refused_after_sign_out_all_other_sessions():
    user = make_user()
    victim_phone, victim_laptop = Client(), Client()
    login(victim_phone, user, step_offset=0)
    login(victim_laptop, user, step_offset=1)
    attacker = _steal(victim_phone)
    post(victim_laptop, "/accounts/security/sessions/end-others/")
    assert _refused(attacker)
    assert get(victim_laptop, "/accounts/security/").status_code == 200


def test_stolen_cookie_is_refused_after_the_victim_changes_password():
    user = make_user()
    victim_phone, victim_laptop = Client(), Client()
    login(victim_phone, user, step_offset=0)
    login(victim_laptop, user, step_offset=1)
    attacker = _steal(victim_phone)
    r = post(
        victim_laptop,
        "/accounts/password/",
        {"old_password": PW, "new_password1": NEW_PW, "new_password2": NEW_PW},
    )
    assert r["Location"] == "/accounts/security/"
    assert _refused(attacker)


def test_cookie_stolen_before_mfa_is_worthless_after_login():
    """Session fixation: a cookie captured at the password step is replaced once MFA succeeds."""
    user = make_user()
    victim = Client()
    post(victim, "/accounts/login/", {"username": user.university_id, "password": PW})
    early = _steal(victim)
    post(victim, "/accounts/mfa/verify/", {"code": code_for(device_of(user).secret)})
    assert is_logged_in(victim)
    assert _refused(early)


def test_session_cookie_cannot_be_read_by_scripts_or_sent_over_http():
    victim = Client()
    login(victim, make_user())
    cookie = victim.cookies[COOKIE]
    assert cookie["httponly"] and cookie["secure"] and cookie["path"] == "/"
    page = get(victim, "/accounts/security/")
    assert cookie.value.encode() not in page.content  # never echoed into the page


def test_ending_a_hijacked_session_is_audited():
    user = make_user()
    victim_phone, victim_laptop = Client(), Client()
    login(victim_phone, user, step_offset=0)
    login(victim_laptop, user, step_offset=1)
    post(victim_laptop, "/accounts/security/sessions/end-others/")
    assert AuditLog.objects.filter(action="auth.sessions_ended", actor_id=user.pk).exists()
