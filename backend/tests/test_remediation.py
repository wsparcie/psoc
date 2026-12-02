"""Tests for the remediation agent: PR only, never auto-merge, retest after merge."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.vcs import GiteaError
from app.config import Settings
from app.db import Base
from app.findings_store import upsert_finding
from app.main import create_app
from app.models import Asset, AssetKind, Remediation, Scope, ScopeKind, Severity
from app.security import hash_password

PASSWORD = "remediation-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class FakeVCS:
    def __init__(self):
        self.calls = []

    def open_pull_request(self, *, branch, title, patch):
        self.calls.append({"branch": branch, "title": title, "patch": patch})
        return "https://git.test/pr/1"


class FailingVCS:
    def open_pull_request(self, *, branch, title, patch):
        raise GiteaError("422: patch does not apply")


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def __call__(self, tool, target):
        self.calls.append((tool, target))


class RemediationTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            asset = Asset(kind=AssetKind.url, value="https://a.lab.test")
            session.add(asset)
            session.flush()
            finding = upsert_finding(
                session,
                fingerprint="9" * 64,
                title="outdated library",
                severity=Severity.high,
                asset=asset,
            )[0]
            session.commit()
            self.finding_id = finding.id

        self.vcs = FakeVCS()
        self.executor = FakeExecutor()
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings,
            db_factory=self.Session,
            verifier_executor=self.executor,
            remediation_vcs=self.vcs,
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _create(self):
        response = self.client.post(
            f"/findings/{self.finding_id}/remediation",
            json={"patch": "diff --git a/lib b/lib", "title": "Bump library"},
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_creates_pull_request_and_never_merges(self):
        remediation = self._create()
        self.assertEqual(remediation["status"], "pr_open")
        self.assertEqual(remediation["pr_url"], "https://git.test/pr/1")
        self.assertTrue(remediation["branch"].startswith("remediation/"))
        self.assertEqual(len(self.vcs.calls), 1)
        self.assertEqual(self.vcs.calls[0]["title"], "Bump library")
        self.assertEqual(self.vcs.calls[0]["patch"], "diff --git a/lib b/lib")

    def test_retest_blocked_until_merged(self):
        remediation = self._create()
        response = self.client.post(f"/remediations/{remediation['id']}/retest")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.executor.calls, [])

    def test_retest_after_merge(self):
        remediation = self._create()
        merged = self.client.post(f"/remediations/{remediation['id']}/merged")
        self.assertEqual(merged.json()["status"], "merged")

        retested = self.client.post(f"/remediations/{remediation['id']}/retest")
        self.assertEqual(retested.status_code, 200)
        self.assertEqual(retested.json()["status"], "retested")
        self.assertEqual(self.executor.calls, [("nuclei", "https://a.lab.test")])

    def test_vcs_failure_returns_502_and_creates_no_remediation(self):
        app = create_app(
            self.app.state.settings,
            db_factory=self.Session,
            verifier_executor=self.executor,
            remediation_vcs=FailingVCS(),
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        response = client.post(
            f"/findings/{self.finding_id}/remediation",
            json={"patch": "diff --git a/lib b/lib", "title": "Bump library"},
        )
        self.assertEqual(response.status_code, 502)
        with self.Session() as session:
            self.assertEqual(session.query(Remediation).count(), 0)

    def test_unavailable_without_vcs(self):
        app = create_app(
            self.app.state.settings,
            db_factory=self.Session,
            verifier_executor=self.executor,
            remediation_vcs=None,
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        response = client.post(
            f"/findings/{self.finding_id}/remediation", json={"patch": "x"}
        )
        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
