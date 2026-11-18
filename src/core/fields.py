"""Custom model fields."""

from __future__ import annotations

from django.core.exceptions import FieldError
from django.db import models

from core import crypto


class EncryptedTextField(models.TextField):
    """A text column that is encrypted in Python before it reaches PostgreSQL.

    The database only ever sees Fernet tokens. Filtering on the plaintext is impossible by
    design (each encryption is randomised), so every lookup except `isnull` raises instead of
    silently matching nothing; use a blind index column for equality checks.
    """

    description = "Text encrypted with Fernet (AES + HMAC) before it reaches the database"

    def from_db_value(self, value, expression, connection):
        if value is None or value == "":
            return value
        return crypto.decrypt(value)

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if value is None or value == "":
            return value
        return crypto.encrypt(value)

    def get_lookup(self, lookup_name):
        if lookup_name != "isnull":
            raise FieldError(
                f"'{self.name}' is encrypted and cannot be filtered with '{lookup_name}'; "
                "use its blind-index column instead."
            )
        return super().get_lookup(lookup_name)

    def get_transform(self, lookup_name):
        return None  # no lower()/contains()/... on ciphertext; falls through to get_lookup
