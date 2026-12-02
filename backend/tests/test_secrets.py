"""Tests for secret scanning: hashes + masked previews, never raw secrets."""

import hashlib
import json
import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.jobs.runner import CompletedProcess
from app.jobs.scanners import default_tools
from app.jobs.service import enqueue, run_job
from app.models import JobLog, Secret

# Built at runtime so no contiguous secret-shaped literal is committed.
RAW = "TESTONLY" + "fake" + "secret" + "0123456789"

GITLEAKS_OUTPUT = json.dumps(
    [
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API key",
            "Secret": RAW,
            "File": "app.js",
            "StartLine": 3,
        }
    ]
)

TRUFFLEHOG_OUTPUT = (
    json.dumps(
        {
            "DetectorName": "AWSCredentials",
            "Raw": RAW,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "bundle.js"}}},
        }
    )
    + "\n"
)


class FixtureRunner:
    def __init__(self, output):
        self.output = output
        self.argv = None
        self.emitted = []

    def run(self, argv, *, timeout, on_line, should_cancel, stdin=None):
        self.argv = argv
        for line in self.output.splitlines():
            self.emitted.append(line)
            on_line("stdout", line)
        return CompletedProcess(0, self.output, "")


class SecretsTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _run(self, tool, path, output):
        with self.Session() as session:
            job = enqueue(
                session,
                tool=tool,
                target=path,
                params={"path": path},
                tools=default_tools(),
            )
            job_id = job.id
        runner = FixtureRunner(output)
        result = run_job(self.Session, job_id, runner=runner, tools=default_tools())
        return result, runner

    def _secrets(self):
        with self.Session() as session:
            return session.execute(select(Secret)).scalars().all()

    def _logs(self):
        with self.Session() as session:
            return [log.message for log in session.execute(select(JobLog)).scalars()]

    def test_gitleaks_stores_hash_and_masked_preview(self):
        result, runner = self._run("gitleaks", "/tmp/repo", GITLEAKS_OUTPUT)
        self.assertEqual(result.status.value, "completed")
        self.assertEqual(runner.argv[:3], ["gitleaks", "detect", "--source"])
        self.assertIn("/tmp/repo", runner.argv)

        secrets = self._secrets()
        self.assertEqual(len(secrets), 1)
        secret = secrets[0]
        self.assertEqual(
            secret.fingerprint, hashlib.sha256(RAW.encode("utf-8")).hexdigest()
        )
        self.assertNotEqual(secret.preview, RAW)
        self.assertNotIn(RAW, secret.preview)
        self.assertIn("*", secret.preview)
        self.assertEqual(secret.service, "generic-api-key")
        self.assertEqual(secret.location, "app.js:3")

    def test_raw_secret_never_reaches_the_log(self):
        self._run("gitleaks", "/tmp/repo", GITLEAKS_OUTPUT)
        self.assertFalse(any(RAW in message for message in self._logs()))
        self.assertTrue(any("output suppressed" in message for message in self._logs()))

    def test_trufflehog_disables_verification(self):
        result, runner = self._run("trufflehog", "/tmp/js", TRUFFLEHOG_OUTPUT)
        self.assertEqual(result.status.value, "completed")
        self.assertIn("--no-verification", runner.argv)
        self.assertIn("--no-update", runner.argv)

        secrets = self._secrets()
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0].service, "AWSCredentials")
        self.assertEqual(secrets[0].location, "bundle.js")

    def test_same_secret_deduplicates(self):
        self._run("gitleaks", "/tmp/repo", GITLEAKS_OUTPUT)
        self._run("gitleaks", "/tmp/repo", GITLEAKS_OUTPUT)
        self.assertEqual(len(self._secrets()), 1)


if __name__ == "__main__":
    unittest.main()
