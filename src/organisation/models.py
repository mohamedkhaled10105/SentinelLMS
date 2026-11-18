"""Organisation group (proposal Section 3): faculties, departments, programmes, academic_terms."""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel


class Faculty(BaseModel):
    code = models.CharField(max_length=20, unique=True)
    name = models.CharField(max_length=200)
    head = models.ForeignKey(  # the Dean
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "faculties"
        ordering = ["code"]
        verbose_name_plural = "faculties"

    def __str__(self) -> str:
        return self.code


class Department(BaseModel):
    faculty = models.ForeignKey(Faculty, on_delete=models.PROTECT, related_name="departments")
    code = models.CharField(max_length=20, unique=True)
    name = models.CharField(max_length=200)
    head = models.ForeignKey(  # Head of Department
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "departments"
        ordering = ["code"]

    def __str__(self) -> str:
        return self.code


class Programme(BaseModel):
    department = models.ForeignKey(Department, on_delete=models.PROTECT, related_name="programmes")
    code = models.CharField(max_length=20, unique=True)
    name = models.CharField(max_length=200)
    head = models.ForeignKey(  # Programme Leader
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "programmes"
        ordering = ["code"]

    def __str__(self) -> str:
        return self.code


class AcademicTerm(BaseModel):
    code = models.CharField(max_length=20, unique=True)  # e.g. "2026-FALL"
    name = models.CharField(max_length=100)
    start_date = models.DateField()
    end_date = models.DateField()
    is_current = models.BooleanField(default=False)

    class Meta:
        db_table = "academic_terms"
        ordering = ["-start_date"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(end_date__gt=models.F("start_date")), name="terms_end_after_start"
            ),
            models.UniqueConstraint(
                fields=["is_current"], condition=models.Q(is_current=True), name="terms_one_current"
            ),
        ]

    def __str__(self) -> str:
        return self.code
