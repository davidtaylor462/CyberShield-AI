"""LangGraph checkpoints in PostgreSQL. Tables are created by database.migrate."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from psycopg import AsyncConnection
from psycopg.rows import DictRow, dict_row
from psycopg_pool import AsyncConnectionPool

import contracts
from database.migrate import libpq_url

STATE_TYPES = [
    (value.__module__, value.__name__)
    for value in (getattr(contracts, name) for name in contracts.__all__)
    if isinstance(value, type)
]


@asynccontextmanager
async def checkpointer(database_url: str) -> AsyncIterator[AsyncPostgresSaver]:
    pool: AsyncConnectionPool[AsyncConnection[DictRow]] = AsyncConnectionPool(
        libpq_url(database_url),
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
        open=False,
    )
    await pool.open()
    try:
        yield AsyncPostgresSaver(
            pool, serde=JsonPlusSerializer(allowed_msgpack_modules=STATE_TYPES)
        )
    finally:
        await pool.close()
