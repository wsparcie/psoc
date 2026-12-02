"""Scope CRUD and checks, backed by ``app.scope.Scope``.

The database stores allow/deny entries; every check compiles them into an
``app.scope.Scope`` policy so the allow-list rules live in exactly one place.
Denied checks and every mutation are written to the audit log.
"""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Scope, ScopeKind
from app.scope import OutOfScope, Scope as ScopePolicy

router = APIRouter(prefix="/scope", tags=["scope"])


class EntryIn(BaseModel):
    kind: ScopeKind
    value: str


class EntryUpdate(BaseModel):
    kind: ScopeKind | None = None
    value: str | None = None


class CheckIn(BaseModel):
    target: str


def _actor(request: Request) -> str:
    return request.session.get("username") or "admin"


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _serialize(entry: Scope) -> dict:
    return {
        "id": entry.id,
        "kind": entry.kind.value,
        "value": entry.value,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def _validate_value(value: str) -> str:
    value = value.strip()
    try:
        ScopePolicy(allow=(value,)).check(value)
    except OutOfScope as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"invalid scope value: {value!r}",
        ) from exc
    return value


def _policy(session: Session) -> ScopePolicy:
    entries = session.execute(select(Scope)).scalars().all()
    allow = tuple(e.value for e in entries if e.kind == ScopeKind.allow)
    deny = tuple(e.value for e in entries if e.kind == ScopeKind.deny)
    return ScopePolicy(allow=allow, deny=deny)


@router.get("")
def list_entries(session: Session = Depends(get_session)) -> list[dict]:
    entries = session.execute(select(Scope).order_by(Scope.id)).scalars().all()
    return [_serialize(e) for e in entries]


@router.post("/check")
def check_target(
    payload: CheckIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict[str, str]:
    policy = _policy(session)
    try:
        host = policy.check(payload.target)
    except OutOfScope as exc:
        write_audit(
            session,
            "scope.check.denied",
            _actor(request),
            target=payload.target,
            ip=_ip(request),
        )
        session.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    return {"target": payload.target, "host": host}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_entry(
    payload: EntryIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    value = _validate_value(payload.value)
    entry = Scope(kind=payload.kind, value=value)
    session.add(entry)
    write_audit(
        session,
        "scope.create",
        _actor(request),
        target=value,
        detail={"kind": payload.kind.value},
        ip=_ip(request),
    )
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="scope entry already exists"
        ) from None
    session.refresh(entry)
    return _serialize(entry)


@router.put("/{entry_id}")
def update_entry(
    entry_id: int,
    payload: EntryUpdate,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    entry = session.get(Scope, entry_id)
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")

    if payload.kind is not None:
        entry.kind = payload.kind
    if payload.value is not None:
        entry.value = _validate_value(payload.value)

    write_audit(
        session,
        "scope.update",
        _actor(request),
        target=entry.value,
        detail={"id": entry.id, "kind": entry.kind.value},
        ip=_ip(request),
    )
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="scope entry already exists"
        ) from None
    session.refresh(entry)
    return _serialize(entry)


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_entry(
    entry_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    entry = session.get(Scope, entry_id)
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")

    write_audit(
        session,
        "scope.delete",
        _actor(request),
        target=entry.value,
        detail={"id": entry.id, "kind": entry.kind.value},
        ip=_ip(request),
    )
    session.delete(entry)
    session.commit()
