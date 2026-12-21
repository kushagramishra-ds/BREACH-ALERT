"""Database session / connection management.

By default connects to PostgreSQL via the BREACHALERT_DATABASE_URL env var
(or redis/cache via BREACHALERT_REDIS_URL for later modules). Falls back to
an in-memory SQLite database when no URL is configured so that local demo /
tests run without external infra (Milestone 4).
"""

from __future__ import annotations

import os
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from backend.app.db.base import Base

# Default to SQLite for local demo / tests when no real DB is configured.
DEFAULT_DATABASE_URL = "sqlite:///:memory:"


def _resolve_database_url() -> str:
    url = os.environ.get("BREACHALERT_DATABASE_URL")
    if url:
        return url
    return DEFAULT_DATABASE_URL


def create_engine_from_env(echo: bool = False):
    url = _resolve_database_url()
    connect_args: dict = {}
    if url.startswith("sqlite"):
        # check_same_thread=False lets FastAPI use the connection across threads
        connect_args["check_same_thread"] = False
    kwargs: dict = {}
    if url in ("sqlite://", "sqlite:///:memory:"):
        # One shared connection, otherwise every thread would see its own empty in-memory DB.
        from sqlalchemy.pool import StaticPool

        kwargs["poolclass"] = StaticPool
    return create_engine(url, echo=echo, connect_args=connect_args, **kwargs)


_engine = None
_SessionLocal = None


def get_engine():
    global _engine
    if _engine is None:
        _engine = create_engine_from_env()
    return _engine


def get_session_factory() -> sessionmaker:
    global _SessionLocal
    if _SessionLocal is None:
        _SessionLocal = sessionmaker(bind=get_engine(), autoflush=False, autocommit=False)
    return _SessionLocal


def get_session() -> Iterator[Session]:
    """Yield a SQLAlchemy Session (context-managed)."""
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()


def create_all() -> None:
    """Create all tables (used by tests and local demo bootstrap)."""
    Base.metadata.create_all(bind=get_engine())


def drop_all() -> None:
    """Drop all tables (tests only)."""
    Base.metadata.drop_all(bind=get_engine())
