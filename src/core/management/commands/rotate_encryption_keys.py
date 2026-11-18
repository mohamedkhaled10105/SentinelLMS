"""Re-encrypt every (enc) column under the newest Fernet key.

Key rotation procedure (documented in the report):
  1. generate a new key and put it on the FIRST line of secrets/fernet_keys (keep the old one below);
  2. restart web/worker so they encrypt with the new key and can still decrypt old values;
  3. run `manage.py rotate_encryption_keys`;
  4. remove the old key from the secret and restart again.
"""

from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import transaction

from core import crypto
from core.fields import EncryptedTextField


def encrypted_fields():
    for model in apps.get_models():
        names = [f.name for f in model._meta.concrete_fields if isinstance(f, EncryptedTextField)]
        if names:
            yield model, names


class Command(BaseCommand):
    help = "Re-encrypt all encrypted columns with the newest key in the fernet_keys secret."

    def handle(self, *args, **options):
        crypto.reset_key_cache()
        total = 0
        for model, names in encrypted_fields():
            count = 0
            manager = model._base_manager  # includes soft-deleted rows
            with transaction.atomic():
                for obj in manager.select_for_update().only("pk", *names).iterator(chunk_size=500):
                    # Reading decrypted with whichever key fits; update() encrypts with the newest.
                    manager.filter(pk=obj.pk).update(**{n: getattr(obj, n) for n in names})
                    count += 1
            total += count
            self.stdout.write(f"  {model._meta.db_table}: {count} row(s), columns {', '.join(names)}")
        self.stdout.write(self.style.SUCCESS(f"Re-encrypted {total} row(s) under the newest key."))
