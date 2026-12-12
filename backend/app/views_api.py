"""Saved filter presets for list pages (findings, alerts, audit)."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import SavedView
from app.security import actor, client_ip

router = APIRouter(prefix="/views", tags=["views"])

PAGES = {"findings", "alerts", "audit"}


class ViewIn(BaseModel):
    name: str
    page: str
    params: dict = Field(default_factory=dict)


def _view_dict(view: SavedView) -> dict:
    return {
        "id": view.id,
        "name": view.name,
        "page": view.page,
        "params": view.params,
        "created_by": view.created_by,
        "created_at": view.created_at.isoformat() if view.created_at else None,
    }


@router.get("")
def list_views(
    page: str | None = None, session: Session = Depends(get_session)
) -> list[dict]:
    statement = select(SavedView).order_by(SavedView.id)
    if page is not None:
        statement = statement.where(SavedView.page == page)
    rows = session.execute(statement).scalars().all()
    return [_view_dict(row) for row in rows]


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_view(
    payload: ViewIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    name = payload.name.strip()
    if not name or len(name) > 64:
        raise HTTPException(status_code=422, detail="name must be 1..64 characters")
    if payload.page not in PAGES:
        raise HTTPException(
            status_code=422, detail=f"page must be one of {sorted(PAGES)}"
        )
    if not isinstance(payload.params, dict):
        raise HTTPException(status_code=422, detail="params must be an object")
    exists = session.execute(
        select(SavedView).where(
            SavedView.page == payload.page, SavedView.name == name
        )
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=409, detail="a view with that name exists")
    view = SavedView(
        name=name,
        page=payload.page,
        params=payload.params,
        created_by=actor(request),
    )
    session.add(view)
    write_audit(
        session,
        "view.create",
        actor(request),
        target=f"{payload.page}:{name}",
        detail={"page": payload.page},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(view)
    return _view_dict(view)


@router.delete("/{view_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_view(
    view_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    view = session.get(SavedView, view_id)
    if view is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    write_audit(
        session,
        "view.delete",
        actor(request),
        target=f"{view.page}:{view.name}",
        detail={"id": view.id},
        ip=client_ip(request),
    )
    session.delete(view)
    session.commit()
