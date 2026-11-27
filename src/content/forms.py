"""Forms for modules and materials. Explicit fields only (never `__all__`)."""

from __future__ import annotations

from django import forms
from django.conf import settings
from django.core.exceptions import ValidationError

from .models import CourseModule, Material
from .sanitise import check_link
from .uploads import ALLOWED_EXTENSIONS


class ModuleForm(forms.ModelForm):
    release_at = forms.DateTimeField(
        required=False,
        label="Release to students at (UTC, optional)",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
        help_text="Leave empty to release straight away. Before this time students cannot see the module.",
    )

    class Meta:
        model = CourseModule
        fields = ["title", "release_at"]


class MaterialForm(forms.ModelForm):
    url = forms.URLField(
        required=False,
        max_length=200,
        assume_scheme="https",
        label="Link (for external links, https:// only)",
    )
    upload = forms.FileField(
        required=False,
        label="File",
        help_text=f"Up to 25 MB. Allowed: {', '.join(ALLOWED_EXTENSIONS)}. Every file is checked by its "
        "content and scanned for malware before anyone can download it.",
        widget=forms.ClearableFileInput(attrs={"accept": ",".join(ALLOWED_EXTENSIONS)}),
    )

    class Meta:
        model = Material
        fields = ["type", "title", "body", "url"]
        labels = {"body": "Text (for text pages)"}
        widgets = {"body": forms.Textarea(attrs={"rows": 8})}
        help_texts = {
            "body": "Basic formatting only (paragraphs, lists, bold, links). Scripts and styles are removed."
        }

    def clean_url(self):
        url = self.cleaned_data.get("url", "")
        return check_link(url) if url else url

    def clean(self):
        data = super().clean()
        kind = data.get("type")
        upload = data.get("upload")
        existing = not self.instance._state.adding  # UUID pks exist before saving, so pk is no guide
        if upload is not None and upload.size > settings.SENTINEL_MAX_UPLOAD_BYTES:
            self.add_error("upload", "The file is larger than the 25 MB limit.")
        if kind == Material.Type.LINK and not data.get("url"):
            self.add_error("url", "Enter the link.")
        if kind == Material.Type.PAGE and not (data.get("body") or "").strip():
            self.add_error("body", "Enter the text.")
        if kind == Material.Type.FILE and upload is None and not (existing and self.instance.file_id):
            self.add_error("upload", "Choose a file.")
        if kind != Material.Type.FILE and upload is not None:
            self.add_error("upload", "Only file materials take a file.")
        if existing and kind != self.instance.type:
            raise ValidationError(
                "The type of an existing material cannot be changed; add a new one instead."
            )
        return data
