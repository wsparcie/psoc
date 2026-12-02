"""Database engine and session helpers.

The connection URL comes from the ``DATABASE_URL`` environment variable. A
fallback of ``sqlite://`` keeps imports and offline unit tests working without
any configuration; real deployments (and Alembic migrations) always pass a
PostgreSQL URL.
"""

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite://")


class Base(DeclarativeBase):
    """Declarative base shared by every ORM model."""


def engine(url: str | None = None) -> Engine:
    return create_engine(url if url is not None else DATABASE_URL)


def session_factory(url: str | None = None) -> sessionmaker[Session]:
    return sessionmaker(bind=engine(url), expire_on_commit=False)
