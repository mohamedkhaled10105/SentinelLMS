"""Phase 1: field-level encryption (Fernet/MultiFernet), blind index and key rotation."""

import io

import pytest
from cryptography.fernet import Fernet
from django.core.exceptions import FieldError
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction

from accounts.models import MFADevice, User
from core import crypto
from core.tests import factories
from sentinel.secretfiles import read_secret

pytestmark = pytest.mark.django_db

NATIONAL_ID = "29801011234567"


def _raw(table: str, column: str, pk) -> str:
    with connection.cursor() as c:
        c.execute(f'SELECT "{column}" FROM "{table}" WHERE id = %s', [pk])  # constant names only
        return c.fetchone()[0]


def test_values_are_ciphertext_in_the_database_and_plaintext_in_python():
    u = factories.user(national_id=NATIONAL_ID, phone="+201001234567")
    raw_nid = _raw("users", "national_id", u.pk)
    raw_phone = _raw("users", "phone", u.pk)
    assert NATIONAL_ID not in raw_nid and "1001234567" not in raw_phone
    assert raw_nid.startswith("gAAAAA")  # Fernet token
    fresh = User.objects.get(pk=u.pk)
    assert fresh.national_id == NATIONAL_ID and fresh.phone == "+201001234567"


def test_same_plaintext_encrypts_differently_each_time():
    a = factories.user(phone="+201000000000")
    b = factories.user(phone="+201000000000")
    assert _raw("users", "phone", a.pk) != _raw("users", "phone", b.pk)


def test_tampered_ciphertext_is_rejected():
    token = crypto.encrypt("secret value")
    tampered = token[:-5] + ("A" if token[-5] != "A" else "B") + token[-4:]
    with pytest.raises(crypto.InvalidToken):
        crypto.decrypt(tampered)


def test_mfa_secret_is_encrypted():
    u = factories.user()
    d = MFADevice.objects.create(user=u, name="phone", secret="JBSWY3DPEHPK3PXP")
    assert "JBSWY3DPEHPK3PXP" not in _raw("mfa_devices", "secret", d.pk)
    assert MFADevice.objects.get(pk=d.pk).secret == "JBSWY3DPEHPK3PXP"


def test_filtering_on_an_encrypted_column_is_refused():
    with pytest.raises(FieldError, match="encrypted"):
        list(User.objects.filter(national_id=NATIONAL_ID))
    with pytest.raises(FieldError):
        list(User.objects.filter(phone__icontains="100"))
    assert User.objects.filter(phone__isnull=True).count() == 0  # isnull is allowed


def test_blind_index_enforces_unique_national_id_without_decrypting():
    factories.user(national_id=NATIONAL_ID)
    u = User.objects.get(national_id_hash=crypto.blind_index(NATIONAL_ID, "national_id"))
    assert u.national_id == NATIONAL_ID
    with pytest.raises(IntegrityError), transaction.atomic():
        factories.user(national_id="2980101 1234567")  # same ID, different formatting


def test_blind_index_is_keyed_and_domain_separated():
    h = crypto.blind_index(NATIONAL_ID, "national_id")
    assert len(h) == 64 and NATIONAL_ID not in h
    assert h != crypto.blind_index(NATIONAL_ID, "phone")


@pytest.fixture
def rotated_keys(tmp_path, monkeypatch):
    """Simulate step 1 of a rotation: a new key on top, the old key kept below."""
    old = read_secret("fernet_keys").split()[0]
    new = Fernet.generate_key().decode()
    path = tmp_path / "fernet_keys"
    path.write_text(f"{new}\n{old}\n")
    yield old, new, path
    crypto.reset_key_cache()


def test_key_rotation_reencrypts_under_the_new_key(rotated_keys, monkeypatch):
    old, new, path = rotated_keys
    u = factories.user(national_id=NATIONAL_ID, phone="+201001234567")
    old_token = _raw("users", "phone", u.pk)
    assert Fernet(old.encode()).decrypt(old_token.encode())  # written with the old key

    monkeypatch.setenv("FERNET_KEYS_FILE", str(path))
    crypto.reset_key_cache()
    assert User.objects.get(pk=u.pk).phone == "+201001234567"  # old data still readable

    call_command("rotate_encryption_keys", stdout=io.StringIO())
    new_token = _raw("users", "phone", u.pk)
    assert new_token != old_token
    assert Fernet(new.encode()).decrypt(new_token.encode()) == b"+201001234567"
    # blind index is independent of the Fernet key, so lookups survive rotation
    assert User.objects.filter(national_id_hash=crypto.blind_index(NATIONAL_ID, "national_id")).exists()
