"""Evidence bundle builder.

Creates a ZIP archive containing:
  - alert JSON rows
  - audit log JSON rows
  - manifest.json (sha-256 of every file)
  - manifest.sig (Ed25519 hex signature of manifest.json)

The private key is provided at call time from env EVIDENCE_SIGNING_KEY_PEM
(base64-encoded PEM). If the key is absent the bundle is created unsigned.
"""

from __future__ import annotations

import base64
import io
import json
import os
import zipfile
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AuditLog
from app.evidence.signing import build_manifest, sign_bytes


def _get_signing_key() -> bytes | None:
    """Read Ed25519 private key PEM from env EVIDENCE_SIGNING_KEY_PEM (b64)."""
    raw = os.environ.get("EVIDENCE_SIGNING_KEY_PEM")
    if not raw:
        return None
    try:
        return base64.b64decode(raw)
    except Exception:
        return None


def _alert_rows(session: Session, alert_ids: list[int] | None) -> list[dict]:
    q = select(Alert)
    if alert_ids:
        q = q.where(Alert.id.in_(alert_ids))
    return [
        {
            "id": a.id,
            "source": a.source,
            "severity": a.severity.value if a.severity else None,
            "title": a.title,
            "source_ip": a.source_ip,
            "dest_ip": a.dest_ip,
            "event_time": a.event_time.isoformat() if a.event_time else None,
            "ingested_at": a.ingested_at.isoformat() if a.ingested_at else None,
        }
        for a in session.execute(q).scalars().all()
    ]


def _audit_rows(session: Session, since: datetime | None) -> list[dict]:
    q = select(AuditLog).order_by(AuditLog.id)
    if since:
        q = q.where(AuditLog.created_at >= since)
    return [
        {
            "id": r.id,
            "action": r.action,
            "actor": r.actor,
            "target": r.target,
            "ip": r.ip,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in session.execute(q).scalars().all()
    ]


def build_bundle(
    session: Session,
    alert_ids: list[int] | None = None,
    since: datetime | None = None,
) -> tuple[bytes, str | None]:
    """Build an evidence ZIP bundle.

    Returns (zip_bytes, signature_hex | None).
    signature_hex is None when the signing key is not configured.
    """
    alerts = _alert_rows(session, alert_ids)
    audits = _audit_rows(session, since)
    alerts_json = json.dumps(alerts, indent=2).encode()
    audits_json = json.dumps(audits, indent=2).encode()

    files: dict[str, bytes] = {
        "alerts.json": alerts_json,
        "audit.json": audits_json,
    }
    manifest = build_manifest(files)
    files["manifest.json"] = manifest

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)

    zip_bytes = buf.getvalue()

    # Sign manifest
    priv_pem = _get_signing_key()
    sig_hex: str | None = None
    if priv_pem:
        sig_hex = sign_bytes(manifest, priv_pem)
        sig_buf = io.BytesIO()
        with zipfile.ZipFile(sig_buf, "a") as zf:
            # Append signature file into the ZIP
            pass
        # Re-build with signature included
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                zf.writestr(name, content)
            zf.writestr("manifest.sig", sig_hex.encode())
        zip_bytes = buf2.getvalue()

    return zip_bytes, sig_hex
