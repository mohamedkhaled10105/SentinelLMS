from django.apps import AppConfig


class AuditConfig(AppConfig):
    name = "audit"
    verbose_name = "Audit log and security events"
    default_auto_field = "django.db.models.BigAutoField"
