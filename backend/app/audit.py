"""Audit trail: every mutating or refused action is recorded."""

from sqlalchemy.orm import Session

from app.models import AuditLog


def write_audit(
    session: Session,
    action: str,
    actor: str,
    *,
    target: str | None = None,
    detail: dict | None = None,
    ip: str | None = None,
) -> AuditLog:
    entry = AuditLog(action=action, actor=actor, target=target, detail=detail, ip=ip)
    session.add(entry)
    return entry
