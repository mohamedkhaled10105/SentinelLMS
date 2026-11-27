from django.urls import path

from content import views as content_views

from . import views

app_name = "courses"

urlpatterns = [
    path("", views.my_courses, name="mine"),
    path("admin/", views.course_admin, name="admin"),
    path("admin/<uuid:pk>/approve/", views.approve_course, name="approve"),
    path("<uuid:pk>/", views.offering_detail, name="detail"),
    path("<uuid:pk>/enrolments/", views.enrolments, name="enrolments"),
    path("enrolments/<uuid:pk>/withdraw/", views.withdraw, name="withdraw"),
    # content (modules, materials, downloads)
    path("<uuid:offering_pk>/modules/add/", content_views.module_add, name="module_add"),
    path("modules/<uuid:pk>/edit/", content_views.module_edit, name="module_edit"),
    path("modules/<uuid:pk>/delete/", content_views.module_delete, name="module_delete"),
    path("modules/<uuid:module_pk>/materials/add/", content_views.material_add, name="material_add"),
    path("materials/<uuid:pk>/", content_views.material_page, name="material"),
    path("materials/<uuid:pk>/edit/", content_views.material_edit, name="material_edit"),
    path("materials/<uuid:pk>/delete/", content_views.material_delete, name="material_delete"),
    path("materials/<uuid:pk>/download/", content_views.download, name="download"),
]
