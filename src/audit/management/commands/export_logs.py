"""Nightly hashed export (proposal 5.7): "a nightly hashed export to an external drive preserves
history even if the VM is compromised".

For one UTC day it writes, into <out>/<YYYY-MM-DD>/:
  logs.ndjson.gz    every SentinelLMS log line from Loki (timestamp, labels, line)
  audit.ndjson.gz   the day's audit_log rows, including their prev_hash/row_hash chain
  manifest.json     SHA-256 of each file, line counts, the last audit row hash, and the SHA-256
                    of the PREVIOUS day's manifest, so the exported days form a hash chain too
  manifest.sha256   SHA-256 of manifest.json
An existing day is never overwritten (append-only). Phase 12 copies the folder to the external
backup drive; changing or deleting any earlier day breaks the chain.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import urllib.parse
import urllib.request
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from audit.models import AuditLog

PAGE = 5000


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def loki_lines(base: str, start_ns: int, end_ns: int):
    """All lines of the day, oldest first, paging through Loki's query_range API."""
    if not base.startswith(("http://", "https://")):
        raise CommandError("LOKI_URL must be an http(s) URL")
    cursor = start_ns
    while cursor < end_ns:
        query = urllib.parse.urlencode(
            {
                "query": '{project="sentinellms"}',
                "start": cursor,
                "end": end_ns,
                "limit": PAGE,
                "direction": "forward",
            }
        )
        url = f"{base.rstrip('/')}/loki/api/v1/query_range?{query}"
        # nosemgrep: sentinel-no-server-side-fetch  # fixed internal Loki URL from settings, never user input
        with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310  # nosec B310
            data = json.load(resp)
        rows = [
            (int(ts), stream["stream"], line)
            for stream in data["data"]["result"]
            for ts, line in stream["values"]
        ]
        if not rows:
            return
        rows.sort(key=lambda r: r[0])
        yield from rows
        if len(rows) < PAGE:
            return
        cursor = rows[-1][0] + 1


class Command(BaseCommand):
    help = "Export one day's logs and audit entries with a chained SHA-256 manifest."

    def add_arguments(self, parser):
        parser.add_argument("--date", help="UTC day, YYYY-MM-DD (default: yesterday)")
        parser.add_argument("--out", help="export directory (default: SENTINEL_LOG_EXPORT_DIR)")

    def handle(self, *args, **options):
        day = (
            date.fromisoformat(options["date"])
            if options["date"]
            else datetime.now(UTC).date() - timedelta(days=1)
        )
        out = Path(options["out"] or settings.SENTINEL_LOG_EXPORT_DIR)
        folder = out / day.isoformat()
        if folder.exists():
            raise CommandError(f"{folder} already exists: exports are append-only and never overwritten.")
        start = datetime(day.year, day.month, day.day, tzinfo=UTC)
        end = start + timedelta(days=1)
        previous = self._previous_manifest_hash(out, day)

        folder.mkdir(mode=0o700, parents=True)
        os.umask(0o077)
        counts = {}

        logs = folder / "logs.ndjson.gz"
        n = 0
        with gzip.open(logs, "wt", encoding="utf-8") as fh:
            for ts, labels, line in loki_lines(
                settings.LOKI_URL, int(start.timestamp() * 1e9), int(end.timestamp() * 1e9)
            ):
                fh.write(json.dumps({"ts": ts, "labels": labels, "line": line}, ensure_ascii=False) + "\n")
                n += 1
        counts["logs.ndjson.gz"] = n

        audit = folder / "audit.ndjson.gz"
        n, last_hash = 0, None
        with gzip.open(audit, "wt", encoding="utf-8") as fh:
            for row in (
                AuditLog.objects.filter(occurred_at__gte=start, occurred_at__lt=end)
                .order_by("id")
                .values(
                    "id",
                    "occurred_at",
                    "actor_id",
                    "actor_role",
                    "action",
                    "object_type",
                    "object_id",
                    "ip_address",
                    "outcome",
                    "details",
                    "prev_hash",
                    "row_hash",
                )
            ):
                fh.write(json.dumps(row, default=str, ensure_ascii=False) + "\n")
                n, last_hash = n + 1, row["row_hash"]
        counts["audit.ndjson.gz"] = n

        manifest = {
            "system": "SentinelLMS",
            "date": day.isoformat(),
            "created_at": datetime.now(UTC).isoformat(),
            "files": {name: sha256_file(folder / name) for name in counts},
            "line_counts": counts,
            "audit_last_row_hash": last_hash,
            "previous_manifest_sha256": previous,
        }
        mpath = folder / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (folder / "manifest.sha256").write_text(f"{sha256_file(mpath)}  manifest.json\n", encoding="utf-8")
        self.stdout.write(f"exported {day}: {counts} -> {folder}")

    @staticmethod
    def _previous_manifest_hash(out: Path, day: date) -> str | None:
        earlier = sorted(p for p in out.glob("????-??-??") if p.name < day.isoformat())
        if not earlier:
            return None
        mfile = earlier[-1] / "manifest.sha256"
        if not mfile.exists():
            raise CommandError(f"{earlier[-1]} has no manifest.sha256: the chain is broken.")
        return mfile.read_text(encoding="utf-8").split()[0]
