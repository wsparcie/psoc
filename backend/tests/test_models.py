"""Unit tests for the SQLAlchemy models, run against in-memory SQLite."""

import unittest

from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import (
    Asset,
    AssetKind,
    Finding,
    FindingHistory,
    FindingStatus,
    Scope,
    ScopeKind,
    Scan,
    ScanStatus,
    Severity,
)


def _engine():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def _fk_pragma(dbapi_conn, _record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


class ModelTest(unittest.TestCase):
    def setUp(self):
        self.engine = _engine()
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_scope_roundtrip_and_defaults(self):
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            session.add(Scope(kind=ScopeKind.deny, value="prod.lab.test"))
            session.commit()

            rows = session.query(Scope).order_by(Scope.kind).all()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].kind, ScopeKind.allow)
        self.assertEqual(rows[1].value, "prod.lab.test")
        self.assertIsNotNone(rows[0].created_at)

    def test_scope_kind_value_unique(self):
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="example.test"))
            session.flush()
            session.add(Scope(kind=ScopeKind.allow, value="example.test"))
            with self.assertRaises(IntegrityError):
                session.flush()

    def test_asset_roundtrip_and_defaults(self):
        with self.Session() as session:
            asset = Asset(kind=AssetKind.host, value="192.0.2.5")
            session.add(asset)
            session.commit()
            session.refresh(asset)
            self.assertEqual(asset.technologies, [])
            self.assertIsNotNone(asset.first_seen)
            self.assertIsNotNone(asset.last_seen)

    def test_asset_technologies_persisted(self):
        with self.Session() as session:
            asset = Asset(kind=AssetKind.url, value="https://a.lab.test", technologies=["nginx", "react"])
            session.add(asset)
            session.commit()
            session.refresh(asset)
            self.assertEqual(asset.technologies, ["nginx", "react"])

    def test_scan_status_default_and_roundtrip(self):
        with self.Session() as session:
            scan = Scan(tool="nmap", target="192.0.2.5")
            session.add(scan)
            session.commit()
            session.refresh(scan)
            self.assertEqual(scan.status, ScanStatus.pending)
            self.assertIsNone(scan.started_at)
            self.assertIsNone(scan.raw_output_path)

    def test_finding_defaults_and_enum_roundtrip(self):
        with self.Session() as session:
            finding = Finding(
                fingerprint="a" * 64,
                title="Exposed admin interface",
                severity=Severity.high,
                status=FindingStatus.confirmed,
            )
            session.add(finding)
            session.commit()
            session.refresh(finding)
            self.assertEqual(finding.severity, Severity.high)
            self.assertEqual(finding.status, FindingStatus.confirmed)
            self.assertFalse(finding.kev)
            self.assertEqual(finding.epss, None)

    def test_finding_fingerprint_unique(self):
        with self.Session() as session:
            session.add(Finding(fingerprint="b" * 64, title="first"))
            session.flush()
            session.add(Finding(fingerprint="b" * 64, title="second"))
            with self.assertRaises(IntegrityError):
                session.flush()

    def test_finding_asset_relationship(self):
        with self.Session() as session:
            asset = Asset(kind=AssetKind.domain, value="example.test")
            finding = Finding(fingerprint="c" * 64, title="title", asset=asset)
            session.add(finding)
            session.commit()
            session.refresh(asset)
            self.assertEqual(asset.findings, [finding])
            self.assertEqual(finding.asset, asset)

    def test_finding_history_relationship_and_cascade(self):
        with self.Session() as session:
            finding = Finding(fingerprint="d" * 64, title="title")
            finding.history.append(
                FindingHistory(old_status=FindingStatus.new, new_status=FindingStatus.confirmed)
            )
            session.add(finding)
            session.commit()

            session.refresh(finding)
            self.assertEqual(len(finding.history), 1)
            self.assertEqual(finding.history[0].new_status, FindingStatus.confirmed)

            session.delete(finding)
            session.commit()
            self.assertEqual(session.query(FindingHistory).count(), 0)

    def test_asset_delete_sets_finding_asset_null(self):
        with self.Session() as session:
            asset = Asset(kind=AssetKind.host, value="192.0.2.5")
            finding = Finding(fingerprint="e" * 64, title="title", asset=asset)
            session.add_all([asset, finding])
            session.commit()

            session.delete(asset)
            session.commit()
            session.refresh(finding)
            self.assertIsNone(finding.asset_id)


if __name__ == "__main__":
    unittest.main()
