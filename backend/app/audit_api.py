"""Admin-only, paginated audit log viewer."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import AuditLog

router = APIRouter(prefix="/audit", tags=["audit"])


def _entry(entry: AuditLog) -> dict:
    return {
        "id": entry.id,
        "action": entry.action,
        "actor": entry.actor,
        "target": entry.target,
        "detail": entry.detail,
        "ip": entry.ip,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


@router.get("")
def list_audit(
    action: str | None = None,
    actor: str | None = None,
    q: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
) -> dict:
    statement = select(AuditLog)
    count = select(func.count()).select_from(AuditLog)
    if action:
        statement = statement.where(AuditLog.action == action)
        count = count.where(AuditLog.action == action)
    if actor:
        statement = statement.where(AuditLog.actor == actor)
        count = count.where(AuditLog.actor == actor)
    if q:
        like = f"%{q}%"
        condition = or_(
            AuditLog.target.ilike(like), AuditLog.action.ilike(like)
        )
        statement = statement.where(condition)
        count = count.where(condition)
    total = session.execute(count).scalar_one()
    rows = (
        session.execute(
            statement.order_by(AuditLog.id.desc()).limit(limit).offset(offset)
        )
        .scalars()
        .all()
    )
    return {
        "items": [_entry(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
