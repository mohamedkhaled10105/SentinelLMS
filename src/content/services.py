"""Course content (proposal Section 3, "Content"): modules and materials. Callers check
permissions first; every change is audited."""

from __future__ import annotations

from django.db import transaction
from django.db.models import Max
from django.utils import timezone

from audit import services as audit
from rbac import access

from . import uploads
from .models import CourseModule, Material, StoredFile
from .sanitise import check_link, clean_html


def can_see_unreleased(user, offering) -> bool:
    """Teaching staff and the Head of Department see modules before their release date."""
    return access.has_perm(user, "material.update", offering) or access.has_perm(
        user, "offering.create", offering
    )


def visible_modules(user, offering):
    modules = CourseModule.objects.filter(offering=offering).prefetch_related("materials__file")
    if not can_see_unreleased(user, offering):
        now = timezone.now()
        modules = [m for m in modules if m.release_at is None or m.release_at <= now]
    return list(modules)


def is_released(module: CourseModule) -> bool:
    return module.release_at is None or module.release_at <= timezone.now()


# --------------------------------------------------------------------------- modules
def save_module(*, actor, module: CourseModule, request=None) -> CourseModule:
    creating = module._state.adding
    if creating:
        top = CourseModule.objects.filter(offering=module.offering).aggregate(m=Max("position"))["m"]
        module.position = 0 if top is None else top + 1
    module.save()
    audit.record(
        "module.create" if creating else "module.update",
        actor=actor,
        obj=module,
        request=request,
        details={
            "title": module.title,
            "release_at": module.release_at.isoformat() if module.release_at else None,
        },
    )
    return module


def delete_module(*, actor, module: CourseModule, request=None) -> None:
    for material in list(module.materials.all()):
        delete_material(actor=actor, material=material, request=request)
    audit.record("module.delete", actor=actor, obj=module, request=request, details={"title": module.title})
    module.delete()


# --------------------------------------------------------------------------- materials
def save_material(*, actor, material: Material, upload=None, request=None) -> Material:
    """Sanitise text pages, check links, and quarantine a new file before saving."""
    creating = material._state.adding
    old_file = None
    if material.type == Material.Type.PAGE:
        material.body, material.url, material.file = clean_html(material.body), "", None
    elif material.type == Material.Type.LINK:
        material.url, material.body, material.file = check_link(material.url), "", None
    if upload is not None:
        old_file = material.file if not creating else None
        material.file = uploads.store_upload(upload, user=actor)
        audit.record(
            "file.upload",
            actor=actor,
            obj=material.file,
            request=request,
            details={
                "name": material.file.original_name,
                "mime": material.file.mime_type,
                "size": material.file.size_bytes,
                "sha256": material.file.sha256,
            },
        )
        file_id = str(material.file.pk)
        transaction.on_commit(lambda: _queue_scan(file_id), robust=True)
    if creating:
        top = Material.objects.filter(module=material.module).aggregate(m=Max("position"))["m"]
        material.position = 0 if top is None else top + 1
    material.save()
    if old_file is not None:
        _discard_file(old_file)
    audit.record(
        "material.create" if creating else "material.update",
        actor=actor,
        obj=material,
        request=request,
        details={"title": material.title, "type": material.type},
    )
    return material


def delete_material(*, actor, material: Material, request=None) -> None:
    file = material.file
    audit.record(
        "material.delete", actor=actor, obj=material, request=request, details={"title": material.title}
    )
    material.delete()
    if file is not None:
        _discard_file(file)


def _discard_file(f: StoredFile) -> None:
    # Bytes go only after the database change commits, so a rolled-back request keeps its file.
    transaction.on_commit(lambda: uploads.remove_bytes(f), robust=True)
    f.delete()


def _queue_scan(file_id: str) -> None:
    from .tasks import scan_file

    scan_file.delay(file_id)


def record_download(*, request, material: Material) -> None:
    audit.record(
        "file.download",
        obj=material.file,
        request=request,
        details={"material": str(material.pk), "name": material.file.original_name},
    )
