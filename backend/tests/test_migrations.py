"""Integration test: Alembic migrations apply and roll back cleanly.

Runs the real migration chain against a throwaway SQLite database so the
upgrade/downgrade path is exercised in CI without a PostgreSQL service.
"""

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]

CORE_TABLES = {
    "scopes",
    "assets",
    "findings",
    "cves",
    "alerts",
    "jobs",
    "plan_runs",
    "plan_steps",
}


def _alembic(url: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "DATABASE_URL": url}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _tables(path: str) -> set[str]:
    with sqlite3.connect(path) as connection:
        rows = connection.execute(
            "select name from sqlite_master where type='table'"
        ).fetchall()
    return {row[0] for row in rows}


class MigrationTest(unittest.TestCase):
    def test_upgrade_then_downgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "migrate.db")
            url = f"sqlite:///{path}"

            upgrade = _alembic(url, "upgrade", "head")
            self.assertEqual(upgrade.returncode, 0, upgrade.stderr)
            tables = _tables(path)
            self.assertTrue(CORE_TABLES <= tables, CORE_TABLES - tables)

            downgrade = _alembic(url, "downgrade", "base")
            self.assertEqual(downgrade.returncode, 0, downgrade.stderr)
            remaining = _tables(path) - {"alembic_version"}
            self.assertEqual(remaining, set())


if __name__ == "__main__":
    unittest.main()
