from django.apps import AppConfig


class ContentConfig(AppConfig):
    name = "content"
    verbose_name = "Course content and file store"
    default_auto_field = "django.db.models.BigAutoField"
