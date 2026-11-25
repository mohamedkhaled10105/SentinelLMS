"""Identity group (proposal Section 3): users, mfa_devices, recovery_codes, password_history."""

from __future__ import annotations

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.db.models.functions import Lower
from django_otp.models import Device, ThrottlingMixin, TimestampMixin

from core import crypto
from core.fields import EncryptedTextField
from core.models import BaseModel


class UserManager(BaseUserManager):
    use_in_migrations = True

    def create_user(self, university_id: str, email: str, password: str | None = None, **extra):
        if not university_id or not email:
            raise ValueError("university_id and email are required")
        user = self.model(university_id=university_id, email=self.normalize_email(email), **extra)
        user.set_password(password)  # None -> unusable password until the first-login flow
        user.save(using=self._db)
        return user


class User(AbstractBaseUser, BaseModel):
    university_id = models.CharField(max_length=32, unique=True)
    email = models.EmailField(max_length=254)
    # Django's Argon2id hash, stored in the column the schema calls password_hash.
    password = models.CharField("password", max_length=255, db_column="password_hash")
    name = models.CharField(max_length=150)
    national_id = EncryptedTextField(blank=True, default="")  # (enc)
    # NULL (not "") when there is no national ID, so the partial unique index ignores those rows.
    national_id_hash = models.CharField(max_length=64, null=True, blank=True, editable=False)  # noqa: DJ001
    phone = EncryptedTextField(blank=True, default="")  # (enc)
    mfa_enabled = models.BooleanField(default=False)
    failed_logins = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    last_login = models.DateTimeField(null=True, blank=True, db_column="last_login_at")
    is_active = models.BooleanField(default=True)

    objects = UserManager()

    USERNAME_FIELD = "university_id"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = ["email"]

    class Meta:
        db_table = "users"
        constraints = [
            # E-mail is unique regardless of case (Alice@x and alice@x are the same person).
            models.UniqueConstraint(Lower("email"), name="users_email_ci_unique"),
            models.UniqueConstraint(
                fields=["national_id_hash"],
                condition=models.Q(national_id_hash__isnull=False),
                name="users_national_id_unique",
            ),
            models.CheckConstraint(
                condition=models.Q(failed_logins__lte=1000), name="users_failed_logins_sane"
            ),
        ]

    def __str__(self) -> str:
        return self.university_id

    def save(self, *args, **kwargs):
        # Keep the blind index in step with the encrypted national ID.
        self.national_id_hash = (
            crypto.blind_index(self.national_id, "national_id") if self.national_id else None
        )
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and "national_id" in update_fields:
            kwargs["update_fields"] = {*update_fields, "national_id_hash"}
        super().save(*args, **kwargs)

    # Django admin (reachable only through the SSH tunnel, proposal 5.2): System Administrators
    # with an active grant, and only for the organisation structure. Academic records are never
    # registered in the admin, so "admins cannot see academic records" (proposal 2.1) holds there too.
    ADMIN_APPS = frozenset({"organisation"})

    @property
    def is_staff(self) -> bool:
        from rbac.access import INSTITUTION, has_perm

        return has_perm(self, "org.manage", INSTITUTION)

    def has_perm(self, perm, obj=None) -> bool:
        return self.is_staff and perm.split(".", 1)[0] in self.ADMIN_APPS

    def has_module_perms(self, app_label) -> bool:
        return self.is_staff and app_label in self.ADMIN_APPS


class MFADevice(TimestampMixin, ThrottlingMixin, Device, BaseModel):
    """TOTP authenticator. Built on django-otp's abstract Device, but the shared secret is
    encrypted at rest (stock django-otp stores it in plaintext). Verification logic: Phase 2."""

    secret = EncryptedTextField()  # (enc) base32 TOTP seed
    digits = models.PositiveSmallIntegerField(default=6)
    step = models.PositiveSmallIntegerField(default=30)
    tolerance = models.PositiveSmallIntegerField(default=1)
    drift = models.SmallIntegerField(default=0)
    last_t = models.BigIntegerField(default=-1)  # last accepted time-step: blocks code replay

    class Meta:
        db_table = "mfa_devices"
        constraints = [
            models.CheckConstraint(condition=models.Q(digits__in=[6, 8]), name="mfa_digits_valid"),
            models.CheckConstraint(condition=models.Q(tolerance__lte=2), name="mfa_tolerance_max_2"),
        ]

    def get_throttle_factor(self) -> int:
        return 1


class RecoveryCode(BaseModel):
    """One-time backup codes, stored only as hashes."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.CharField(max_length=255)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "recovery_codes"


class PasswordHistory(BaseModel):
    """Hashes of previous passwords; the last 5 are blocked from reuse (Phase 2 validator)."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="password_history")
    password_hash = models.CharField(max_length=255)

    class Meta:
        db_table = "password_history"
        ordering = ["-created_at"]
