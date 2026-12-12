"""Application settings loaded from the environment.

Secrets are never hard-coded: the admin password is only stored as an Argon2
hash in ``ADMIN_PASSWORD_HASH`` and the session cookie is signed with
``SESSION_SECRET``. Missing values fail closed (nobody can log in) rather than
falling back to a default password.
"""

import os
import secrets
from dataclasses import dataclass

_TRUE = {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    admin_username: str = "admin"
    admin_password_hash: str = ""
    session_secret: str = ""
    session_cookie: str = "soc_session"
    session_max_age: int = 8 * 60 * 60
    session_https_only: bool = False
    login_max_attempts: int = 5
    login_window_seconds: int = 5 * 60
    rate_limit_per_minute: int = 600
    database_url: str = "sqlite://"
    # OIDC (optional). When issuer/client id are set, /auth/oidc/* is enabled.
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_groups_claim: str = "groups"
    oidc_admin_group: str = ""
    oidc_operator_group: str = ""
    oidc_default_role: str = "viewer"
    oidc_post_login_redirect: str = "/"
    # MCP over HTTP (streamable). Bearer token required; empty disables it.
    mcp_http_token: str = ""
    mcp_allow_actions: bool = False
    # Optional outbound webhook for high/critical findings (off when empty).
    webhook_url: str = ""

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_redirect_uri)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            admin_username=os.environ.get("ADMIN_USERNAME", "admin"),
            admin_password_hash=os.environ.get("ADMIN_PASSWORD_HASH", ""),
            # An ephemeral secret keeps development working without a config
            # file; set SESSION_SECRET in production so sessions survive a
            # restart (and across multiple workers).
            session_secret=os.environ.get("SESSION_SECRET") or secrets.token_urlsafe(32),
            session_cookie=os.environ.get("SESSION_COOKIE", "soc_session"),
            session_max_age=int(os.environ.get("SESSION_MAX_AGE", 8 * 60 * 60)),
            session_https_only=os.environ.get(
                "SESSION_COOKIE_SECURE", ""
            ).lower() in _TRUE,
            login_max_attempts=int(os.environ.get("LOGIN_MAX_ATTEMPTS", 5)),
            login_window_seconds=int(os.environ.get("LOGIN_WINDOW_SECONDS", 5 * 60)),
            rate_limit_per_minute=int(os.environ.get("RATE_LIMIT_PER_MINUTE", 600)),
            database_url=os.environ.get("DATABASE_URL", "sqlite://"),
            oidc_issuer=os.environ.get("OIDC_ISSUER", "").rstrip("/"),
            oidc_client_id=os.environ.get("OIDC_CLIENT_ID", ""),
            oidc_client_secret=os.environ.get("OIDC_CLIENT_SECRET", ""),
            oidc_redirect_uri=os.environ.get(
                "OIDC_REDIRECT_URI", "http://127.0.0.1:8000/auth/oidc/callback"
            ),
            oidc_scopes=os.environ.get("OIDC_SCOPES", "openid email profile"),
            oidc_groups_claim=os.environ.get("OIDC_GROUPS_CLAIM", "groups"),
            oidc_admin_group=os.environ.get("OIDC_ADMIN_GROUP", ""),
            oidc_operator_group=os.environ.get("OIDC_OPERATOR_GROUP", ""),
            oidc_default_role=os.environ.get("OIDC_DEFAULT_ROLE", "viewer"),
            oidc_post_login_redirect=os.environ.get("OIDC_POST_LOGIN_REDIRECT", "/"),
            mcp_http_token=os.environ.get("MCP_HTTP_TOKEN", ""),
            mcp_allow_actions=os.environ.get("SOC_MCP_ALLOW_ACTIONS", "").lower()
            in _TRUE,
            webhook_url=os.environ.get("WEBHOOK_URL", ""),
        )
