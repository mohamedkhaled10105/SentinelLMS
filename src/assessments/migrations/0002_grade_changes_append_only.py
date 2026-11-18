"""grade_changes is insert-only (proposal Section 3): no UPDATE, DELETE or TRUNCATE, enforced
both by privileges (lms_app) and by triggers (everyone, including the owner)."""

from django.db import migrations

FORWARD = r"""
CREATE TRIGGER grade_changes_no_change
  BEFORE UPDATE OR DELETE ON grade_changes
  FOR EACH ROW EXECUTE FUNCTION sentinel_forbid_change();
CREATE TRIGGER grade_changes_no_truncate
  BEFORE TRUNCATE ON grade_changes
  FOR EACH STATEMENT EXECUTE FUNCTION sentinel_forbid_change();

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lms_app') THEN
    REVOKE UPDATE, DELETE, TRUNCATE ON grade_changes FROM lms_app;
  END IF;
END
$$;
"""

REVERSE = r"""
DROP TRIGGER IF EXISTS grade_changes_no_truncate ON grade_changes;
DROP TRIGGER IF EXISTS grade_changes_no_change ON grade_changes;
"""


class Migration(migrations.Migration):
    dependencies = [
        ("assessments", "0001_initial"),
        ("audit", "0002_audit_chain_triggers"),  # provides sentinel_forbid_change()
    ]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
