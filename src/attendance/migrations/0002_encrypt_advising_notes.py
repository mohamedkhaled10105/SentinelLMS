"""Phase 7: advising notes become a Fernet-encrypted column (like national IDs and MFA secrets).
Any notes written before this migration are encrypted in place."""

import core.fields
from django.db import migrations


def encrypt_existing(apps, schema_editor):
    from core import crypto

    with schema_editor.connection.cursor() as cur:
        cur.execute("SELECT id, notes FROM advising_links WHERE notes <> ''")
        for pk, notes in cur.fetchall():
            try:
                crypto.decrypt(notes)
                continue  # already encrypted
            except Exception:  # noqa: BLE001, S112 - plaintext from before this migration
                pass
            cur.execute("UPDATE advising_links SET notes = %s WHERE id = %s", [crypto.encrypt(notes), pk])


class Migration(migrations.Migration):
    dependencies = [("attendance", "0001_initial")]
    operations = [
        migrations.AlterField(
            model_name="advisinglink",
            name="notes",
            field=core.fields.EncryptedTextField(blank=True, default=""),
        ),
        migrations.RunPython(encrypt_existing, migrations.RunPython.noop),
    ]
