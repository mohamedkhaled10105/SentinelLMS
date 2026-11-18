"""Abstract base models shared by the 36 tables (proposal Section 3).

* Every primary key is a random UUID (v4), so IDs in URLs cannot be guessed or enumerated
  (the only exception is audit_log, whose BIGSERIAL order *is* the hash chain).
* Every table has created_at / updated_at.
* Academic records use soft delete: `delete()` only sets deleted_at, the normal manager hides
  deleted rows, and `all_objects` still sees them for audits, appeals and retention jobs.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.utils import timezone


class BaseModel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True, editable=False)
    updated_at = models.DateTimeField(auto_now=True, editable=False)

    class Meta:
        abstract = True


class SoftDeleteQuerySet(models.QuerySet):
    def delete(self):
        """Bulk delete is a soft delete too, so `qs.delete()` can never erase records."""
        return self.update(deleted_at=timezone.now())

    def hard_delete(self):
        """Real deletion: only for retention jobs and GDPR erasure (Phase 13 privacy module)."""
        return super().delete()

    def alive(self):
        return self.filter(deleted_at__isnull=True)

    def deleted(self):
        return self.filter(deleted_at__isnull=False)


class AliveManager(models.Manager.from_queryset(SoftDeleteQuerySet)):
    def get_queryset(self):
        return super().get_queryset().filter(deleted_at__isnull=True)


class SoftDeleteModel(BaseModel):
    deleted_at = models.DateTimeField(null=True, blank=True, editable=False, db_index=True)

    objects = AliveManager()                                   # default: hides deleted rows
    all_objects = models.Manager.from_queryset(SoftDeleteQuerySet)()

    class Meta:
        abstract = True

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None

    def delete(self, using=None, keep_parents=False):
        self.deleted_at = timezone.now()
        self.save(update_fields=["deleted_at", "updated_at"], using=using)
        return 1, {self._meta.label: 1}

    def restore(self):
        self.deleted_at = None
        self.save(update_fields=["deleted_at", "updated_at"])

    def hard_delete(self, using=None, keep_parents=False):
        return super().delete(using=using, keep_parents=keep_parents)
