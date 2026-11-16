from django.apps import AppConfig


class RbacConfig(AppConfig):
    name = "rbac"
    verbose_name = "Scoped role-based access control"
    default_auto_field = "django.db.models.BigAutoField"
