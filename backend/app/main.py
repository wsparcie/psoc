"""FastAPI application entry point."""

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from app.auth import build_router
from app.config import Settings
from app.security import AuthMiddleware, LoginRateLimiter


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="soc-center", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings

    limiter = LoginRateLimiter(settings.login_max_attempts, settings.login_window_seconds)
    app.state.login_limiter = limiter

    # AuthMiddleware must be inside SessionMiddleware so the session is already
    # loaded when the guard runs. Starlette wraps the last-added middleware
    # outermost, so add the guard first and the session middleware second.
    app.add_middleware(AuthMiddleware, settings=settings)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret,
        session_cookie=settings.session_cookie,
        max_age=settings.session_max_age,
        same_site="lax",
        https_only=False,
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(build_router(settings, limiter))
    return app


app = create_app()
