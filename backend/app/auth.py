"""Login/logout, local and OIDC authentication, and the current user."""

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from starlette.responses import RedirectResponse

from app import oidc
from app.config import Settings
from app.models import User
from app.security import (
    LoginRateLimiter,
    client_key,
    session_role,
    verify_password,
)


class LoginRequest(BaseModel):
    username: str
    password: str


def _authenticate_local(request: Request, settings: Settings, username: str, password: str):
    """Return a session dict for a valid env admin or local DB user, else None."""
    if username == settings.admin_username:
        # The env admin name is reserved; it never falls through to DB users.
        if verify_password(settings.admin_password_hash, password):
            return {"username": username, "role": "admin", "user_id": None}
        return None

    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        return None
    try:
        with factory() as session:
            user = session.execute(
                select(User).where(User.username == username)
            ).scalar_one_or_none()
            if (
                user is None
                or user.provider != "local"
                or not user.active
                or not user.password_hash
                or not verify_password(user.password_hash, password)
            ):
                return None
            user.last_login_at = datetime.now(timezone.utc)
            session.commit()
            return {
                "username": user.username,
                "role": user.role.value,
                "user_id": user.id,
            }
    except Exception:
        # A missing/unavailable user store fails closed.
        return None


def build_router(settings: Settings, limiter: LoginRateLimiter) -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])

    def _transport(request: Request):
        return getattr(request.app.state, "oidc_transport", None)

    @router.post("/login")
    def login(payload: LoginRequest, request: Request) -> dict[str, str]:
        key = client_key(request, payload.username)
        if limiter.is_limited(key):
            raise HTTPException(status_code=429, detail="too many login attempts")

        identity = _authenticate_local(
            request, settings, payload.username, payload.password
        )
        if identity is None:
            limiter.register_failure(key)
            raise HTTPException(status_code=401, detail="invalid credentials")

        limiter.reset(key)
        request.session.clear()
        request.session["authenticated"] = True
        request.session["username"] = identity["username"]
        request.session["role"] = identity["role"]
        if identity["user_id"] is not None:
            request.session["user_id"] = identity["user_id"]
        return {"username": identity["username"]}

    @router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(request: Request) -> Response:
        request.session.clear()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.get("/me")
    def me(request: Request) -> dict[str, object]:
        return {
            "username": request.session.get("username"),
            "role": session_role(request, settings),
            "user_id": request.session.get("user_id"),
        }

    @router.get("/oidc/login")
    def oidc_login(request: Request) -> Response:
        if not settings.oidc_enabled:
            raise HTTPException(status_code=503, detail="OIDC is not configured")
        try:
            discovery = oidc.discover(settings, _transport(request))
        except oidc.OIDCError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        state = oidc.new_state()
        nonce = oidc.new_state()
        request.session["oidc_state"] = state
        request.session["oidc_nonce"] = nonce
        return RedirectResponse(
            oidc.authorization_url(settings, discovery, state, nonce),
            status_code=status.HTTP_302_FOUND,
        )

    @router.get("/oidc/callback")
    def oidc_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
    ) -> Response:
        if not settings.oidc_enabled:
            raise HTTPException(status_code=503, detail="OIDC is not configured")
        expected_state = request.session.pop("oidc_state", None)
        nonce = request.session.pop("oidc_nonce", None)
        if not code or not state or not expected_state or state != expected_state:
            raise HTTPException(status_code=400, detail="invalid OIDC state")

        transport = _transport(request)
        try:
            discovery = oidc.discover(settings, transport)
            tokens = oidc.exchange_code(settings, discovery, code, transport)
            id_token = tokens.get("id_token")
            if not id_token:
                raise oidc.OIDCError("token response has no id_token")
            claims = oidc.verify_id_token(
                settings, discovery, id_token, nonce=nonce, transport=transport
            )
            factory = request.app.state.session_factory
            with factory() as session:
                user = oidc.upsert_user(session, settings, claims)
                session.commit()
                username = user.username
                role = user.role.value
                user_id = user.id
        except oidc.OIDCError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        request.session.clear()
        request.session["authenticated"] = True
        request.session["username"] = username
        request.session["role"] = role
        request.session["user_id"] = user_id
        return RedirectResponse(settings.oidc_post_login_redirect, status_code=302)

    return router
