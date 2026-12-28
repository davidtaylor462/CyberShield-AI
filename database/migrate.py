"""Create roles, run migrations, set up checkpoint tables and grant access.

Run as the database owner: `python -m database.migrate`.
"""

import asyncio
import os
from pathlib import Path

import psycopg
from alembic import command
from alembic.config import Config
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from psycopg import sql
from sqlalchemy.engine import make_url

MIGRATIONS = Path(__file__).parent / "migrations"
CHECKPOINT_TABLES = "checkpoints, checkpoint_blobs, checkpoint_writes"


def libpq_url(url: str) -> str:
    """Turn a SQLAlchemy URL into a libpq connection string."""
    return url.replace("postgresql+psycopg://", "postgresql://", 1)


def _ensure_role(conn: psycopg.Connection, url: str) -> str:
    parsed = make_url(url)
    name, password = parsed.username, parsed.password
    if not name or not password:
        raise ValueError("role URLs need a user name and password")
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,)).fetchone()
    verb = sql.SQL("ALTER" if exists else "CREATE")
    conn.execute(
        sql.SQL("{} ROLE {} LOGIN PASSWORD {}").format(
            verb, sql.Identifier(name), sql.Literal(str(password))
        )
    )
    return name


def _upgrade(migration_url: str) -> None:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.attributes["url"] = migration_url
    command.upgrade(config, "head")


def _grant(migration_url: str, app_url: str, tools_url: str, responder_url: str) -> None:
    with psycopg.connect(libpq_url(migration_url)) as conn:
        app = sql.Identifier(_ensure_role(conn, app_url))
        tools = sql.Identifier(_ensure_role(conn, tools_url))
        responder = sql.Identifier(_ensure_role(conn, responder_url))
        statements = [
            "GRANT USAGE ON SCHEMA public TO {app}, {tools}, {responder}",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON alerts, investigations, evidence, findings, "
            "agent_runs, reports, log_events, assets TO {app}",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON {CHECKPOINT_TABLES} TO {{app}}",
            "GRANT SELECT ON checkpoint_migrations TO {app}",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON incident_memory TO {app}",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON intake_groups, intake_counters TO {app}",
            "GRANT SELECT, INSERT ON audit_log TO {app}",
            "GRANT SELECT ON log_events, assets TO {tools}",
            # What was proposed is fixed; only decisions and outcomes are written later.
            "GRANT SELECT, INSERT ON response_actions TO {app}",
            "GRANT UPDATE (decision, note, decided_at, execution_status, execution_error, "
            "executed_at, verification, verified_at) ON response_actions TO {app}",
            "GRANT SELECT, DELETE ON environment_state TO {app}",
            "GRANT SELECT ON response_actions, assets TO {responder}",
            "GRANT SELECT, INSERT ON environment_state TO {responder}",
        ]
        for statement in statements:
            conn.execute(sql.SQL(statement).format(app=app, tools=tools, responder=responder))


async def migrate(migration_url: str, app_url: str, tools_url: str, responder_url: str) -> None:
    """Bring the database up to date. Safe to run repeatedly."""
    await asyncio.to_thread(_upgrade, migration_url)
    async with AsyncPostgresSaver.from_conn_string(libpq_url(migration_url)) as saver:
        await saver.setup()
    await asyncio.to_thread(_grant, migration_url, app_url, tools_url, responder_url)


def main() -> None:
    """Migrate using URLs from the environment."""
    asyncio.run(
        migrate(
            os.environ["MIGRATION_DATABASE_URL"],
            os.environ["DATABASE_URL"],
            os.environ["TOOLS_DATABASE_URL"],
            os.environ["RESPONDER_DATABASE_URL"],
        )
    )
    print("database is up to date")


if __name__ == "__main__":
    main()
