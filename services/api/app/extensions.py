"""Shared engine, session registry and rate limiter."""

from __future__ import annotations

from flask import g
from flask_jwt_extended import JWTManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, scoped_session, sessionmaker

jwt = JWTManager()

limiter = Limiter(
    key_func=get_remote_address,
    headers_enabled=True,
    strategy="fixed-window",
)

_engine = None
_session_factory: sessionmaker[Session] | None = None
SessionLocal: scoped_session[Session] | None = None


def init_engine(database_url: str, *, echo: bool = False):
    global _engine, _session_factory, SessionLocal
    _engine = create_engine(
        database_url,
        echo=echo,
        future=True,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
    )
    _session_factory = sessionmaker(
        bind=_engine, autoflush=False, expire_on_commit=False, future=True
    )
    SessionLocal = scoped_session(_session_factory)
    return _engine


def get_engine():
    if _engine is None:
        raise RuntimeError("init_engine() has not been called.")
    return _engine


def db_session() -> Session:
    """Request-scoped session; one transaction per request."""
    if SessionLocal is None:
        raise RuntimeError("init_engine() has not been called.")
    if "db_session" not in g:
        g.db_session = SessionLocal()
    return g.db_session


def shutdown_session(exception: BaseException | None = None) -> None:
    session = g.pop("db_session", None)
    if session is None:
        return
    try:
        if exception is not None:
            session.rollback()
    finally:
        session.close()
        if SessionLocal is not None:
            SessionLocal.remove()
