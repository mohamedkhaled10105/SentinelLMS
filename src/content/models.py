"""Content group (proposal Section 3): course_modules, materials, stored_files."""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # mirrors settings.SENTINEL_MAX_UPLOAD_BYTES (proposal 5.2)


class StoredFileScanStatus(models.TextChoices):
    PENDING = "pending", "Waiting for scan"
    CLEAN = "clean", "Clean"
    INFECTED = "infected", "Infected (quarantined)"
    ERROR = "error", "Scan failed"


class StoredFile(BaseModel):
    """Metadata for every upload. The bytes live outside the web root under a random name;
    nothing can be downloaded until the ClamAV scan (Phase 5) marks it clean."""

    ScanStatus = StoredFileScanStatus

    storage_name = models.CharField(max_length=64, unique=True, editable=False)  # random, never user input
    original_name = models.CharField(max_length=255)  # display only, sanitised on upload
    mime_type = models.CharField(max_length=100)  # from libmagic, not the browser
    size_bytes = models.PositiveBigIntegerField()
    sha256 = models.CharField(max_length=64)
    scan_status = models.CharField(max_length=10, choices=ScanStatus.choices, default=ScanStatus.PENDING)
    scanned_at = models.DateTimeField(null=True, blank=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="uploads"
    )

    class Meta:
        db_table = "stored_files"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(size_bytes__gt=0, size_bytes__lte=MAX_UPLOAD_BYTES),
                name="files_size_limit",
            ),
            models.CheckConstraint(
                condition=models.Q(sha256__regex=r"^[0-9a-f]{64}$"), name="files_sha256_hex"
            ),
            models.CheckConstraint(
                condition=models.Q(storage_name__regex=r"^[A-Za-z0-9_-]{32,64}$"),
                name="files_storage_name_safe",
            ),
            models.CheckConstraint(
                condition=models.Q(scan_status__in=StoredFileScanStatus.values),
                name="files_scan_status_valid",
            ),
        ]

    @property
    def is_downloadable(self) -> bool:
        return self.scan_status == self.ScanStatus.CLEAN


class CourseModule(BaseModel):
    offering = models.ForeignKey("courses.CourseOffering", on_delete=models.CASCADE, related_name="modules")
    title = models.CharField(max_length=200)
    position = models.PositiveSmallIntegerField(default=0)
    release_at = models.DateTimeField(null=True, blank=True)  # hidden from students until then

    class Meta:
        db_table = "course_modules"
        ordering = ["position"]
        constraints = [
            models.UniqueConstraint(fields=["offering", "position"], name="modules_unique_position"),
        ]


class MaterialType(models.TextChoices):
    PAGE = "page", "Text page"
    LINK = "link", "External link"
    FILE = "file", "File"


class Material(BaseModel):
    Type = MaterialType

    module = models.ForeignKey(CourseModule, on_delete=models.CASCADE, related_name="materials")
    type = models.CharField(max_length=10, choices=Type.choices)
    title = models.CharField(max_length=200)
    body = models.TextField(blank=True)  # page: sanitised with nh3 on save (Phase 4)
    url = models.URLField(blank=True)  # link: https only (Phase 4)
    file = models.ForeignKey(StoredFile, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    position = models.PositiveSmallIntegerField(default=0)

    class Meta:
        db_table = "materials"
        ordering = ["position"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(type__in=MaterialType.values), name="materials_type_valid"
            ),
            # A file material must point at a file, and only file materials may.
            models.CheckConstraint(
                condition=(
                    models.Q(type="file", file__isnull=False)
                    | (~models.Q(type="file") & models.Q(file__isnull=True))
                ),
                name="materials_file_matches_type",
            ),
            models.CheckConstraint(
                condition=~models.Q(type="link") | ~models.Q(url=""), name="materials_link_has_url"
            ),
        ]
