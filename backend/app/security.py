"""Password checking, login rate limiting and the session guard."""

import time
from collections import deque

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from starlette.datastructures import MutableHeaders
from starlette.requests import Request

from app.config import Settings

_hasher = PasswordHasher()

# Paths that never require a session. Everything else is protected by
# ``AuthMiddleware`` (default deny).
PUBLIC_PATHS = frozenset({"/health", "/auth/login"})


def verify_password(password_hash: str, password: str) -> bool:
    """Return True only for a valid Argon2 hash and matching password."""
    if not password_hash:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def hash_password(password: str) -> str:
    """Hash a password for the ``ADMIN_PASSWORD_HASH`` environment variable."""
    return _hasher.hash(password)


class LoginRateLimiter:
    """Fixed-window limiter for failed login attempts, keyed by client + user.

    In-memory and therefore per-process; the API runs as a single uvicorn
    worker by default, which is the deployment this project targets.
    """

    def __init__(self, max_attempts: int, window_seconds: int, clock=time.monotonic):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, key: str) -> deque[float]:
        now = self._clock()
        attempts = self._failures.setdefault(key, deque())
        while attempts and attempts[0] <= now - self.window_seconds:
            attempts.popleft()
        return attempts

    def is_limited(self, key: str) -> bool:
        return len(self._prune(key)) >= self.max_attempts

    def register_failure(self, key: str) -> None:
        self._prune(key).append(self._clock())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def client_key(request: Request, username: str) -> str:
    client = request.client.host if request.client else "unknown"
    return f"{client}:{username}"


def actor(request: Request) -> str:
    return request.session.get("username") or "admin"


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def is_authenticated(request: Request) -> bool:
    session = request.scope.get("session") or {}
    return session.get("authenticated") is True


class AuthMiddleware:
    """Reject unauthenticated requests to every non-public path with 401.

    Must be added *before* ``SessionMiddleware`` so the session is already
    populated in the request scope when this runs.
    """

    def __init__(self, app, settings: Settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if scope.get("path") in PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return

        if not is_authenticated(Request(scope)):
            from starlette.responses import JSONResponse

            response = JSONResponse({"detail": "unauthorized"}, status_code=401)
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)

# Strict security headers. No 'unsafe-inline' (or 'unsafe-eval') anywhere, so
# injected inline scripts cannot run. The frontend ships an equivalent meta CSP.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class SecurityHeadersMiddleware:
    """Attach strict security headers to every HTTP response."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)
