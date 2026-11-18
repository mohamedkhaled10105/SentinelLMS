from django.apps import AppConfig
from django.db.models.signals import post_migrate


class CoreConfig(AppConfig):
    name = "core"
    verbose_name = "Core"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from core.db import on_post_migrate

        # sender=self: run once per `migrate`, after every app's migrations.
        post_migrate.connect(on_post_migrate, sender=self, dispatch_uid="sentinel-db-privileges")
