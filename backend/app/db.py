"""Database engine and session helpers.

The connection URL comes from the ``DATABASE_URL`` environment variable. A
fallback of ``sqlite://`` keeps imports and offline unit tests working without
any configuration; real deployments (and Alembic migrations) always pass a
PostgreSQL URL.
"""

import os

from fastapi import Request
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite://")


class Base(DeclarativeBase):
    """Declarative base shared by every ORM model."""


def normalise_url(url: str) -> str:
    """Use the psycopg (v3) driver for plain PostgreSQL URLs.

    The image ships ``psycopg``, not ``psycopg2``; accepting the plain
    ``postgresql://`` form keeps ``DATABASE_URL`` values from other tooling
    working without edits.
    """
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def engine(url: str | None = None) -> Engine:
    return create_engine(normalise_url(url if url is not None else DATABASE_URL))


def session_factory(url: str | None = None) -> sessionmaker[Session]:
    return sessionmaker(bind=engine(url), expire_on_commit=False)


class LazySessionFactory:
    """Build the engine on first use so importing the app needs no database."""

    def __init__(self, url: str):
        self._url = url
        self._factory: sessionmaker[Session] | None = None

    def __call__(self) -> Session:
        if self._factory is None:
            self._factory = session_factory(self._url)
        return self._factory()


def get_session(request: Request):
    """FastAPI dependency yielding a database session attached to the app."""
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()
