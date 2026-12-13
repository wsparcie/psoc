"""Backup staleness checker tests (no real filesystem/network/restic)."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from app.backup.checker import check_file_probe, check_http_probe, check_restic_probe


def test_file_probe_fresh(tmp_path):
    sentinel = tmp_path / "last_backup"
    sentinel.write_text("ok")
    result = check_file_probe("test", str(sentinel), max_age_hours=24)
    assert result.stale is False
    assert result.age_hours is not None and result.age_hours < 1


def test_file_probe_stale(tmp_path):
    sentinel = tmp_path / "old_backup"
    sentinel.write_text("ok")
    # fake old mtime
    old_time = time.time() - 50 * 3600
    os.utime(sentinel, (old_time, old_time))
    result = check_file_probe("test", str(sentinel), max_age_hours=24)
    assert result.stale is True
    assert result.age_hours > 24


def test_file_probe_missing():
    result = check_file_probe("test", "/nonexistent/path/backup", max_age_hours=24)
    assert result.stale is True
    assert result.error is not None


def test_http_probe_ok():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    with patch("httpx.get", return_value=mock_resp):
        result = check_http_probe("web", "http://backup.local/status", 24)
    assert result.stale is False


def test_http_probe_down():
    with patch("httpx.get", side_effect=Exception("refused")):
        result = check_http_probe("web", "http://backup.local/status", 24)
    assert result.stale is True
    assert result.error is not None


def test_restic_probe_no_binary():
    with patch("subprocess.run", side_effect=FileNotFoundError()):
        result = check_restic_probe("repo", "/backup/repo", 24)
    assert result.stale is True
    assert "not found" in result.error
