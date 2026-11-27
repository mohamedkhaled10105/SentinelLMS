"""Module and material pages, and the only way to download an uploaded file (proposal 5.2:
"served only through an authorised download view")."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from courses.models import CourseOffering
from rbac import access

from . import services, uploads
from .forms import MaterialForm, ModuleForm
from .models import CourseModule, Material


def _module(pk) -> CourseModule:
    return get_object_or_404(CourseModule.objects.select_related("offering__course__department"), pk=pk)


def _material(pk) -> Material:
    return get_object_or_404(
        Material.objects.select_related("module__offering__course__department", "file"), pk=pk
    )


# --------------------------------------------------------------------------- modules
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def module_add(request, offering_pk):
    offering = get_object_or_404(CourseOffering.objects.select_related("course__department"), pk=offering_pk)
    access.require(request, "material.create", offering)
    form = ModuleForm(request.POST or None, instance=CourseModule(offering=offering))
    if request.method == "POST" and form.is_valid():
        services.save_module(actor=request.user, module=form.instance, request=request)
        messages.success(request, "Module added.")
        return redirect("courses:detail", pk=offering.pk)
    return render(request, "content/module_form.html", {"form": form, "offering": offering})


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def module_edit(request, pk):
    module = _module(pk)
    access.require(request, "material.update", module)
    form = ModuleForm(request.POST or None, instance=module)
    if request.method == "POST" and form.is_valid():
        services.save_module(actor=request.user, module=form.instance, request=request)
        messages.success(request, "Module updated.")
        return redirect("courses:detail", pk=module.offering_id)
    return render(
        request, "content/module_form.html", {"form": form, "offering": module.offering, "module": module}
    )


@login_required
@require_POST
def module_delete(request, pk):
    module = _module(pk)
    access.require(request, "material.delete", module)
    offering_id = module.offering_id
    services.delete_module(actor=request.user, module=module, request=request)
    messages.success(request, "Module and its materials deleted.")
    return redirect("courses:detail", pk=offering_id)


# --------------------------------------------------------------------------- materials
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def material_add(request, module_pk):
    module = _module(module_pk)
    access.require(request, "material.create", module)
    return _material_form(request, Material(module=module), module)


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def material_edit(request, pk):
    material = _material(pk)
    access.require(request, "material.update", material)
    return _material_form(request, material, material.module)


def _material_form(request, material, module):
    form = MaterialForm(request.POST or None, request.FILES or None, instance=material)
    if request.method == "POST" and form.is_valid():
        try:
            services.save_material(
                actor=request.user,
                material=form.instance,
                upload=form.cleaned_data.get("upload"),
                request=request,
            )
        except ValidationError as exc:
            form.add_error("upload" if form.cleaned_data.get("upload") else None, exc)
        else:
            if form.cleaned_data.get("upload"):
                messages.info(
                    request,
                    "File received. It is being scanned for malware and can be downloaded once it is clean.",
                )
            else:
                messages.success(request, "Material saved.")
            return redirect("courses:detail", pk=module.offering_id)
    return render(
        request,
        "content/material_form.html",
        {"form": form, "module": module, "offering": module.offering, "editing": not material._state.adding},
    )


@login_required
@require_POST
def material_delete(request, pk):
    material = _material(pk)
    access.require(request, "material.delete", material)
    offering_id = material.module.offering_id
    services.delete_material(actor=request.user, material=material, request=request)
    messages.success(request, "Material deleted.")
    return redirect("courses:detail", pk=offering_id)


@never_cache
@login_required
@require_GET
def material_page(request, pk):
    material = _material(pk)
    access.require(request, "material.read", material)
    if not services.is_released(material.module) and not services.can_see_unreleased(
        request.user, material.module.offering
    ):
        raise PermissionDenied("material.read.unreleased")
    if material.type != Material.Type.PAGE:
        raise Http404
    return render(
        request, "content/material_page.html", {"material": material, "offering": material.module.offering}
    )


# --------------------------------------------------------------------------- download
@never_cache
@login_required
@require_GET
def download(request, pk):
    material = _material(pk)
    access.require(request, "material.read", material)
    if not services.is_released(material.module) and not services.can_see_unreleased(
        request.user, material.module.offering
    ):
        raise PermissionDenied("material.read.unreleased")
    f = material.file
    if f is None or not f.is_downloadable:
        raise Http404  # not scanned yet, infected or failed: nobody gets the bytes
    path = uploads.clean_path(f)
    if not path.is_file():
        raise Http404
    services.record_download(request=request, material=material)
    response = FileResponse(
        open(path, "rb"), as_attachment=True, filename=f.original_name, content_type=f.mime_type
    )  # noqa: SIM115
    # Always a download, never rendered: even if a browser tried, the sandbox CSP gives it no
    # origin, no scripts and no plugins.
    response["Content-Security-Policy"] = "sandbox; default-src 'none'"
    response["Cache-Control"] = "private, no-store"
    response["X-Download-Options"] = "noopen"
    return response
