"""Application settings loaded from the environment.

Secrets are never hard-coded: the admin password is only stored as an Argon2
hash in ``ADMIN_PASSWORD_HASH`` and the session cookie is signed with
``SESSION_SECRET``. Missing values fail closed (nobody can log in) rather than
falling back to a default password.
"""

import os
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    admin_username: str = "admin"
    admin_password_hash: str = ""
    session_secret: str = ""
    session_cookie: str = "soc_session"
    session_max_age: int = 8 * 60 * 60
    login_max_attempts: int = 5
    login_window_seconds: int = 5 * 60
    database_url: str = "sqlite://"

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
            login_max_attempts=int(os.environ.get("LOGIN_MAX_ATTEMPTS", 5)),
            login_window_seconds=int(os.environ.get("LOGIN_WINDOW_SECONDS", 5 * 60)),
            database_url=os.environ.get("DATABASE_URL", "sqlite://"),
        )
