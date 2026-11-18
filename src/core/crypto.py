"""Application-level field encryption (proposal Section 3: columns marked "(enc)").

* Fernet = AES-128-CBC + HMAC-SHA256 with a random IV, so the same plaintext encrypts
  differently every time and any tampering with the ciphertext is detected.
* MultiFernet holds several keys, newest first: the first key encrypts, every key decrypts.
  That allows key rotation: add a new key at the top of the `fernet_keys` secret, run
  `manage.py rotate_encryption_keys`, then remove the old key.
* Keys live in a Docker secret, never in the database, so a stolen database dump alone
  reveals no protected values.
* Because ciphertext is randomised, encrypted columns cannot be searched. Where an equality
  lookup is needed (national_id uniqueness), a *blind index* is stored next to it: an
  HMAC-SHA256 of the normalised value under a separate key.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from sentinel.secretfiles import read_secret

__all__ = ["InvalidToken", "blind_index", "decrypt", "encrypt", "reset_key_cache", "rotate"]


@lru_cache(maxsize=1)
def _multifernet() -> MultiFernet:
    raw = read_secret(settings.SENTINEL_FERNET_KEYS_SECRET)
    keys = [k for k in re.split(r"[\s,]+", raw) if k]
    try:
        return MultiFernet([Fernet(k.encode("ascii")) for k in keys])
    except (ValueError, TypeError):
        # `from None`: never chain an exception that might echo key material into logs.
        raise ImproperlyConfigured("fernet_keys secret contains an invalid Fernet key") from None


@lru_cache(maxsize=1)
def _blind_index_key() -> bytes:
    key = read_secret(settings.SENTINEL_BLIND_INDEX_SECRET).encode("utf-8")
    if len(key) < 32:
        raise ImproperlyConfigured("blind_index_key secret must be at least 32 characters")
    return key


def reset_key_cache() -> None:
    """Forget cached keys (after a rotation, or in tests)."""
    _multifernet.cache_clear()
    _blind_index_key.cache_clear()


def encrypt(plaintext: str) -> str:
    return _multifernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    return _multifernet().decrypt(token.encode("ascii")).decode("utf-8")


def rotate(token: str) -> str:
    """Re-encrypt a token under the newest key (decrypting with whichever key fits)."""
    return _multifernet().rotate(token.encode("ascii")).decode("ascii")


def blind_index(value: str, purpose: str) -> str:
    """Deterministic keyed hash for equality lookups. `purpose` separates domains, so the
    same national ID and phone number never produce the same index."""
    normalised = re.sub(r"[\s-]+", "", value).upper()
    msg = f"{purpose}\x00{normalised}".encode()
    return hmac.new(_blind_index_key(), msg, hashlib.sha256).hexdigest()
