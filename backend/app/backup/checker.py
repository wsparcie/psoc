"""Backup staleness checker.

Supports multiple probe methods for checking when a backup last ran:
  - file: check mtime of a local path (e.g. a sentinel file written by backup script)
  - http: GET a URL, expect 2xx; use with backup status webhooks or health endpoints
  - restic: run `restic snapshots --last --json` and parse latest snapshot date

Credentials never logged. Restic password from RESTIC_PASSWORD env.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class BackupStatus:
    name: str
    probe_type: str
    last_backup_at: datetime | None
    age_hours: float | None
    stale: bool
    error: str | None


def check_file_probe(name: str, path: str, max_age_hours: float) -> BackupStatus:
    try:
        mtime = Path(path).stat().st_mtime
        last = datetime.fromtimestamp(mtime, tz=timezone.utc)
        age = (datetime.now(timezone.utc) - last).total_seconds() / 3600
        return BackupStatus(name=name, probe_type="file", last_backup_at=last,
                            age_hours=round(age, 1), stale=age > max_age_hours, error=None)
    except OSError as exc:
        return BackupStatus(name=name, probe_type="file", last_backup_at=None,
                            age_hours=None, stale=True, error=str(exc))


def check_http_probe(name: str, url: str, max_age_hours: float) -> BackupStatus:
    import httpx
    try:
        resp = httpx.get(url, timeout=10, follow_redirects=True, verify=False)
        ok = resp.status_code < 400
        return BackupStatus(name=name, probe_type="http", last_backup_at=None,
                            age_hours=None, stale=not ok,
                            error=None if ok else f"HTTP {resp.status_code}")
    except Exception as exc:
        return BackupStatus(name=name, probe_type="http", last_backup_at=None,
                            age_hours=None, stale=True, error=str(exc)[:200])


def check_restic_probe(name: str, repo: str, max_age_hours: float) -> BackupStatus:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = repo
    args = ["restic", "snapshots", "--last", "--json"]
    try:
        result = subprocess.run(args, capture_output=True, timeout=60, env=env)
        data = json.loads(result.stdout)
        if not data:
            return BackupStatus(name=name, probe_type="restic", last_backup_at=None,
                                age_hours=None, stale=True, error="no snapshots")
        ts = data[-1].get("time", "")
        last = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - last).total_seconds() / 3600
        return BackupStatus(name=name, probe_type="restic", last_backup_at=last,
                            age_hours=round(age, 1), stale=age > max_age_hours, error=None)
    except FileNotFoundError:
        return BackupStatus(name=name, probe_type="restic", last_backup_at=None,
                            age_hours=None, stale=True, error="restic not found")
    except Exception as exc:
        return BackupStatus(name=name, probe_type="restic", last_backup_at=None,
                            age_hours=None, stale=True, error=str(exc)[:200])
