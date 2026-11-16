"""Identity models (proposal Section 3, Identity group).

Phase 0 defines only the skeleton of the custom user model, because AUTH_USER_MODEL must
point at it before the first migration ever runs. Phase 1 adds the remaining columns
(national_id/phone encrypted, lockout fields, etc.) and creates the initial migration.
"""
import uuid

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models


class UserManager(BaseUserManager):
    use_in_migrations = True

    def create_user(self, university_id: str, email: str, password: str | None = None, **extra):
        if not university_id or not email:
            raise ValueError("university_id and email are required")
        user = self.model(university_id=university_id, email=self.normalize_email(email), **extra)
        user.set_password(password)  # None -> unusable password until first-login flow
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    university_id = models.CharField(max_length=32, unique=True)
    email = models.EmailField(unique=True)
    # Django's hash column, stored as users.password_hash per the schema.
    password = models.CharField("password", max_length=255, db_column="password_hash")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = UserManager()

    USERNAME_FIELD = "university_id"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = ["email"]

    class Meta:
        db_table = "users"

    def __str__(self) -> str:
        return self.university_id
