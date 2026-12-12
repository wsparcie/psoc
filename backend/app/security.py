"""Password checking, rate limiting, origin checks, roles and the session guard."""

import time
from collections import deque
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.config import Settings

_hasher = PasswordHasher()

# Paths that never require a session. Everything else is protected by
# ``AuthMiddleware`` (default deny).
PUBLIC_PATHS = frozenset(
    {
        "/health",
        "/auth/login",
        "/auth/oidc/login",
        "/auth/oidc/callback",
        "/mcp",
    }
)

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

ROLE_LEVEL = {"viewer": 0, "operator": 1, "admin": 2}


def verify_password(password_hash: str, password: str) -> bool:
    """Return True only for a valid Argon2 hash and matching password."""
    if not password_hash:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def hash_password(password: str) -> str:
    """Hash a password for local users and ``ADMIN_PASSWORD_HASH``."""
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


class RequestRateLimiter:
    """Simple per-key fixed-window request limiter (all requests, not failures)."""

    def __init__(self, max_requests: int, window_seconds: int = 60, clock=time.monotonic):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        if self.max_requests <= 0:
            return True
        now = self._clock()
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window_seconds:
            hits.popleft()
        if len(hits) >= self.max_requests:
            return False
        hits.append(now)
        return True


def client_key(request: Request, username: str) -> str:
    client = request.client.host if request.client else "unknown"
    return f"{client}:{username}"


def actor(request: Request) -> str:
    return request.session.get("username") or "admin"


def session_role(request: Request, settings: Settings) -> str:
    role = request.session.get("role")
    if role in ROLE_LEVEL:
        return role
    # Sessions created before roles existed: the env admin is still an admin.
    if request.session.get("username") == settings.admin_username:
        return "admin"
    return "viewer"


def required_role(method: str, path: str) -> str:
    """Minimum role for a method/path. Unsafe requests default to operator."""
    clean = path.rstrip("/") or "/"
    if clean == "/audit" or clean.startswith("/audit/"):
        return "admin"
    if clean == "/users" or clean.startswith("/users/"):
        return "admin"
    if clean.startswith("/lab/password-audit"):
        return "admin"
    if method in UNSAFE_METHODS:
        return "operator"
    return "viewer"


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def is_authenticated(request: Request) -> bool:
    session = request.scope.get("session") or {}
    return session.get("authenticated") is True


class AuthMiddleware:
    """Default-deny guard: rate limit, same-origin check, auth and roles.

    Must be added *before* ``SessionMiddleware`` so the session is already
    populated in the request scope when this runs.
    """

    def __init__(self, app, settings: Settings):
        self.app = app
        self.settings = settings
        self.limiter = RequestRateLimiter(settings.rate_limit_per_minute)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        client = request.client.host if request.client else "unknown"

        if path != "/health" and not self.limiter.allow(client):
            await JSONResponse(
                {"detail": "rate limit exceeded"}, status_code=429
            )(scope, receive, send)
            return

        if method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None:
                host = request.headers.get("host", "")
                if not _same_origin(origin, host):
                    await JSONResponse(
                        {"detail": "cross-origin request refused"}, status_code=403
                    )(scope, receive, send)
                    return

        if path in PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return

        if not is_authenticated(request):
            await JSONResponse({"detail": "unauthorized"}, status_code=401)(
                scope, receive, send
            )
            return

        role = session_role(request, self.settings)
        needed = required_role(method, path)
        if ROLE_LEVEL.get(role, -1) < ROLE_LEVEL[needed]:
            await JSONResponse(
                {"detail": f"role {needed} required"}, status_code=403
            )(scope, receive, send)
            return

        await self.app(scope, receive, send)


def _same_origin(origin: str, host: str) -> bool:
    if origin in ("null", ""):
        return False
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    return bool(parts.netloc) and parts.netloc.lower() == host.lower()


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
