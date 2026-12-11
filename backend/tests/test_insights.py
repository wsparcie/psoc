"""Tests for safe PoC plans and the attack-surface graph."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api_scan.poc import build_poc
from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import (
    Alert,
    Asset,
    AssetKind,
    Cve,
    Finding,
    Scope,
    ScopeKind,
    Severity,
)
from app.security import hash_password

PASSWORD = "insights-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class InsightsTest(unittest.TestCase):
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
            finding = Finding(
                fingerprint="a" * 64,
                title="Outdated component RCE",
                severity=Severity.high,
                asset=asset,
                cve="CVE-2021-44228",
                location=asset.value,
            )
            session.add(finding)
            session.add(
                Cve(
                    cve_id="CVE-2021-44228",
                    severity=Severity.critical,
                    kev=True,
                    epss=0.97,
                )
            )
            session.add(
                Alert(
                    source="suricata",
                    external_id="e1",
                    title="port scan",
                    severity=Severity.high,
                    asset_id=asset.id,
                )
            )
            session.add(
                Alert(
                    source="wazuh",
                    external_id="e2",
                    title="auth failure",
                    severity=Severity.medium,
                    host="b.lab.test",
                )
            )
            session.commit()
            self.finding_id = finding.id
            self.asset = asset

        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings, db_factory=self.Session, remediation_vcs=None
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_graph_links_assets_findings_alerts_and_cves(self):
        response = self.client.get("/graph")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        types = {node["type"] for node in body["nodes"]}
        self.assertTrue({"asset", "finding", "alert", "cve", "host"} <= types)
        edge_types = {edge["type"] for edge in body["edges"]}
        self.assertIn("affects", edge_types)
        self.assertIn("references", edge_types)
        self.assertIn("observed_on", edge_types)
        self.assertIn("targets", edge_types)
        self.assertGreater(body["counts"]["nodes"], 0)

    def test_poc_for_cve_is_auto_verifiable(self):
        response = self.client.get(f"/findings/{self.finding_id}/poc")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["auto_verifiable"])
        self.assertEqual(body["steps"][0]["id"], "cve-log4shell")
        self.assertEqual(body["recommended_tool"], "nuclei")
        self.assertTrue(any("nvd.nist.gov" in ref for ref in body["references"]))

    def test_poc_manual_cve_is_not_auto_verifiable(self):
        finding = Finding(
            id=10,
            fingerprint="c" * 64,
            title="Path traversal",
            severity=Severity.high,
            asset=self.asset,
            location=self.asset.value,
            cve="CVE-2021-41773",
        )
        poc = build_poc(finding)
        self.assertFalse(poc["auto_verifiable"])
        self.assertEqual(poc["steps"][0]["id"], "cve-apache-traversal")

    def test_poc_unknown_cve_uses_generic_template(self):
        finding = Finding(
            id=11,
            fingerprint="d" * 64,
            title="Some issue",
            severity=Severity.medium,
            asset=self.asset,
            location=self.asset.value,
            cve="CVE-2099-0001",
        )
        poc = build_poc(finding)
        self.assertEqual(poc["steps"][0]["id"], "cve-template")
        self.assertTrue(poc["auto_verifiable"])

    def test_poc_for_tls_uses_read_only_command(self):
        finding = Finding(
            id=9,
            fingerprint="b" * 64,
            title="Weak TLS configuration",
            severity=Severity.medium,
            asset=self.asset,
            location=self.asset.value,
        )
        poc = build_poc(finding)
        self.assertEqual(poc["steps"][0]["id"], "tls-handshake")
        self.assertIn("openssl s_client", poc["steps"][0]["command"])

    def test_poc_verify_creates_scoped_verification_run(self):
        response = self.client.post(f"/findings/{self.finding_id}/poc/verify")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertGreaterEqual(len(body["steps"]), 1)
        tools = {step["tool"] for step in body["steps"]}
        self.assertTrue(tools <= {"httpx", "dnsx", "nmap", "nuclei"})
        self.assertTrue(all(not step["approved"] for step in body["steps"]))


if __name__ == "__main__":
    unittest.main()
