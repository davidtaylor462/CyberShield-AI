"""Async database engine."""

from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine


def make_engine(url: str) -> AsyncEngine:
    """Create an async engine for a `postgresql+psycopg://` URL."""
    return create_async_engine(url, pool_pre_ping=True)
