"""Admin-only user management (local accounts and roles)."""

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Role, User
from app.security import actor, client_ip, hash_password

router = APIRouter(prefix="/users", tags=["users"])

USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


class UserIn(BaseModel):
    username: str
    password: str
    role: Role = Role.viewer
    email: str | None = None


class UserUpdate(BaseModel):
    role: Role | None = None
    active: bool | None = None
    password: str | None = None
    email: str | None = None


def _user_dict(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role.value,
        "active": user.active,
        "provider": user.provider,
        "email": user.email,
        "display_name": user.display_name,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat()
        if user.last_login_at
        else None,
    }


def _load(session: Session, user_id: int) -> User:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return user


@router.get("")
def list_users(session: Session = Depends(get_session)) -> list[dict]:
    users = session.execute(select(User).order_by(User.id)).scalars().all()
    return [_user_dict(user) for user in users]


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_user(
    payload: UserIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if not USERNAME.match(payload.username):
        raise HTTPException(status_code=422, detail="invalid username")
    if len(payload.password) < 8:
        raise HTTPException(
            status_code=422, detail="password must be at least 8 characters"
        )
    exists = session.execute(
        select(User).where(User.username == payload.username)
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=409, detail="username already exists")
    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        active=True,
        provider="local",
        email=payload.email,
    )
    session.add(user)
    write_audit(
        session,
        "user.create",
        actor(request),
        target=payload.username,
        detail={"role": payload.role.value},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(user)
    return _user_dict(user)


@router.put("/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    user = _load(session, user_id)
    changes: dict = {}
    if payload.role is not None:
        user.role = payload.role
        changes["role"] = payload.role.value
    if payload.active is not None:
        user.active = payload.active
        changes["active"] = payload.active
    if payload.email is not None:
        user.email = payload.email
        changes["email"] = payload.email
    if payload.password:
        if len(payload.password) < 8:
            raise HTTPException(
                status_code=422, detail="password must be at least 8 characters"
            )
        user.password_hash = hash_password(payload.password)
        changes["password"] = "changed"
    write_audit(
        session,
        "user.update",
        actor(request),
        target=user.username,
        detail=changes,
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(user)
    return _user_dict(user)


@router.delete("/{user_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    user = _load(session, user_id)
    write_audit(
        session,
        "user.delete",
        actor(request),
        target=user.username,
        detail={"id": user.id},
        ip=client_ip(request),
    )
    session.delete(user)
    session.commit()
