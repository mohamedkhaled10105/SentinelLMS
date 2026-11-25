from django.contrib import admin
from django.contrib.auth.models import Group

from .models import AcademicTerm, Department, Faculty, Programme


@admin.register(Faculty)
class FacultyAdmin(admin.ModelAdmin):
    list_display = ("code", "name")
    fields = ("code", "name")  # heads are appointed through role grants (audited), not here


@admin.register(Department)
class DepartmentAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "faculty")
    fields = ("faculty", "code", "name")


@admin.register(Programme)
class ProgrammeAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "department")
    fields = ("department", "code", "name")


@admin.register(AcademicTerm)
class AcademicTermAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "start_date", "end_date", "is_current")
    fields = ("code", "name", "start_date", "end_date", "is_current")


# Django's built-in groups are not used: access is scoped RBAC (rbac app), managed through audited
# role grants. Removing it keeps the admin limited to the organisation structure.
admin.site.unregister(Group)
