"""Login and logout endpoints for the single administrator account."""

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel

from app.config import Settings
from app.security import LoginRateLimiter, client_key, verify_password


class LoginRequest(BaseModel):
    username: str
    password: str


def build_router(settings: Settings, limiter: LoginRateLimiter) -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])

    @router.post("/login")
    def login(payload: LoginRequest, request: Request) -> dict[str, str]:
        key = client_key(request, payload.username)
        if limiter.is_limited(key):
            raise HTTPException(status_code=429, detail="too many login attempts")

        valid = payload.username == settings.admin_username and verify_password(
            settings.admin_password_hash, payload.password
        )
        if not valid:
            limiter.register_failure(key)
            raise HTTPException(status_code=401, detail="invalid credentials")

        limiter.reset(key)
        request.session.clear()
        request.session["authenticated"] = True
        request.session["username"] = settings.admin_username
        return {"username": settings.admin_username}

    @router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(request: Request) -> Response:
        request.session.clear()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.get("/me")
    def me(request: Request) -> dict[str, str | None]:
        return {"username": request.session.get("username")}

    return router
