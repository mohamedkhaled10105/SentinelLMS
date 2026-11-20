"""TOTP multi-factor authentication (RFC 6238) on top of django-otp's building blocks.

* The shared secret is 160 random bits, stored encrypted (MFADevice.secret is an
  EncryptedTextField) and shown to the user exactly once, as a QR code rendered on our own
  server (never by an online QR service).
* A code is accepted at most once: last_t remembers the last accepted time-step, so a code
  that was phished or shoulder-surfed cannot be replayed, even inside its 30-second window.
* Wrong codes are throttled with an exponential delay (django-otp ThrottlingMixin).
* Recovery codes have ~50 bits of entropy each, so a fast SHA-256 hash is enough (unlike
  passwords, they cannot be guessed from a dictionary). Each works once.
"""

from __future__ import annotations

import base64
import hashlib
import io
import secrets
import time
from urllib.parse import quote, urlencode

import qrcode
import qrcode.image.svg
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django_otp.oath import TOTP

from .models import MFADevice, RecoveryCode, User

_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I: easy to read and type


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def provisioning_uri(user: User, secret: str) -> str:
    issuer = settings.SENTINEL_MFA_ISSUER
    label = quote(f"{issuer}:{user.university_id}")
    params = urlencode({"secret": secret, "issuer": issuer, "digits": 6, "period": 30, "algorithm": "SHA1"})
    return f"otpauth://totp/{label}?{params}"


def qr_data_uri(uri: str) -> str:
    """SVG QR code as a data: URI (CSP allows img-src data:, and no image library is needed)."""
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buffer = io.BytesIO()
    image.save(buffer)
    return "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def confirmed_device(user: User) -> MFADevice | None:
    return MFADevice.objects.filter(user=user, confirmed=True).first()


def pending_device(user: User) -> MFADevice:
    """The not-yet-confirmed device being enrolled, created with a fresh secret if needed."""
    device = MFADevice.objects.filter(user=user, confirmed=False).first()
    if device is None:
        device = MFADevice.objects.create(
            user=user, name="Authenticator app", secret=new_secret(), confirmed=False
        )
    return device


def _normalise(token: str) -> str:
    return "".join(ch for ch in str(token) if not ch.isspace())


def verify_totp(device: MFADevice, token: str) -> tuple[bool, str]:
    """Check a 6-digit code. Returns (ok, reason) where reason is "", "invalid" or "throttled"."""
    allowed, _ = device.verify_is_allowed()
    if not allowed:
        return False, "throttled"
    token = _normalise(token)
    if not (token.isdigit() and len(token) == device.digits):
        device.throttle_increment()
        return False, "invalid"
    totp = TOTP(_key(device.secret), device.step, 0, device.digits, device.drift)
    totp.time = time.time()
    if totp.verify(int(token), device.tolerance, device.last_t + 1):  # min_t: no replay
        device.last_t = totp.t()
        device.throttle_reset(commit=False)
        device.set_last_used_timestamp(commit=False)
        device.save()
        return True, ""
    device.throttle_increment()
    return False, "invalid"


def confirm_device(device: MFADevice) -> None:
    """Activate a freshly verified device and retire any other device of the same user."""
    with transaction.atomic():
        MFADevice.objects.filter(user=device.user).exclude(pk=device.pk).delete()
        device.confirmed = True
        device.save(update_fields=["confirmed", "updated_at"])
        User.objects.filter(pk=device.user_id).update(mfa_enabled=True)
        device.user.mfa_enabled = True


# --------------------------------------------------------------------------- recovery codes
def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def _clean_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def generate_recovery_codes(user: User) -> list[str]:
    """Replace all of the user's recovery codes; return the plaintext codes to show ONCE."""
    codes = [
        "".join(secrets.choice(_CODE_ALPHABET) for _ in range(10))
        for _ in range(settings.SENTINEL_RECOVERY_CODES)
    ]
    with transaction.atomic():
        RecoveryCode.objects.filter(user=user).delete()
        RecoveryCode.objects.bulk_create([RecoveryCode(user=user, code_hash=_hash_code(c)) for c in codes])
    return [f"{c[:5]}-{c[5:]}" for c in codes]


def use_recovery_code(user: User, code: str) -> bool:
    cleaned = _clean_code(code)
    if len(cleaned) != 10:
        return False
    with transaction.atomic():
        match = (
            RecoveryCode.objects.select_for_update()
            .filter(user=user, code_hash=_hash_code(cleaned), used_at__isnull=True)
            .first()
        )
        if match is None:
            return False
        match.used_at = timezone.now()
        match.save(update_fields=["used_at", "updated_at"])
    return True


def remaining_recovery_codes(user: User) -> int:
    return RecoveryCode.objects.filter(user=user, used_at__isnull=True).count()
