from django.urls import path

from . import views

app_name = "rbac"

urlpatterns = [
    path("my-roles/", views.my_roles, name="my_roles"),
    path("roles/", views.roles, name="roles"),
    path("roles/grant/", views.grant, name="grant"),
    path("roles/<uuid:pk>/revoke/", views.revoke, name="revoke"),
    path("helpdesk/", views.helpdesk, name="helpdesk"),
    path("security/", views.security_console, name="security"),
    path("security/action/", views.security_action, name="security_action"),
    path("awareness/", views.awareness, name="awareness"),
    path("access-review/", views.access_review, name="access_review"),
]
