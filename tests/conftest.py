"""Shared fixtures. Tests use their own database and never call a paid API."""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import psycopg
import pytest
from asgi_lifespan import LifespanManager
from sqlalchemy.engine import make_url

from tests.fakes import FakeEmbedder

ROOT = Path(__file__).resolve().parent.parent
TEST_DB = "cybershield_test"
TOKEN = "test-token"
TABLES = (
    "environment_state, response_actions, reports, agent_runs, findings, evidence, "
    "investigations, alerts, audit_log, log_events, assets, incident_memory, "
    "intake_groups, intake_counters"
)


def _env(name: str) -> str:
    if name in os.environ:
        return os.environ[name]
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            key, _, value = line.partition("=")
            if key == name:
                return value
    raise RuntimeError(f"{name} is not set; run `make env`")


def _test_url(name: str) -> str:
    return make_url(_env(name)).set(database=TEST_DB).render_as_string(hide_password=False)


def plain(url: str) -> str:
    """Turn a SQLAlchemy URL into a libpq connection string."""
    return url.replace("postgresql+psycopg://", "postgresql://")


@pytest.fixture(autouse=True)
def no_paid_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even with a credential on this machine, a test cannot reach the Claude API."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")


@pytest.fixture(autouse=True)
def no_model_download(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never load or download the embedding model."""
    from intelligence.memory import embed

    monkeypatch.setattr(embed, "default_embedder", lambda *_: FakeEmbedder())


@pytest.fixture
def spans():
    """Record traces in memory, without content."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from observability import tracing

    exporter = InMemorySpanExporter()
    stop = tracing.configure(exporter=exporter)
    yield exporter
    stop()


@pytest.fixture(scope="session")
def urls() -> dict[str, str]:
    return {
        "migration": _test_url("MIGRATION_DATABASE_URL"),
        "app": _test_url("DATABASE_URL"),
        "tools": _test_url("TOOLS_DATABASE_URL"),
        "responder": _test_url("RESPONDER_DATABASE_URL"),
    }


@pytest.fixture(scope="session")
async def database(urls: dict[str, str]) -> None:
    from database.migrate import migrate

    server = make_url(urls["migration"]).set(database="postgres")
    conn = psycopg.connect(plain(server.render_as_string(hide_password=False)), autocommit=True)
    with conn:
        conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
        conn.execute(f"CREATE DATABASE {TEST_DB}")
    await migrate(urls["migration"], urls["app"], urls["tools"], urls["responder"])


@pytest.fixture
def clean(database: None, urls: dict[str, str]) -> None:
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        conn.execute(f"TRUNCATE {TABLES} CASCADE")


def make_settings(urls: dict[str, str], **overrides: object):
    from apps.api.settings import Settings

    values: dict[str, object] = {
        "database_url": urls["app"],
        "migration_database_url": urls["migration"],
        "tools_database_url": urls["tools"],
        "responder_database_url": urls["responder"],
        "api_token": TOKEN,
        "demo_mode": False,
        "llm_mode": "fake",
        # Never the keys in a developer's .env: tests reach no outside service.
        "virustotal_api_key": "",
        "abuseipdb_api_key": "",
        "otx_api_key": "",
        "internal_domains": "",
        "trace_endpoint": "",  # never a developer's viewer
    }
    return Settings(_env_file=None, **(values | overrides))


@pytest.fixture
def settings(urls: dict[str, str]):
    return make_settings(urls)


async def client_for(app, *, token: str | None = None) -> AsyncIterator[httpx.AsyncClient]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test", headers=headers
        ) as client:
            yield client


@pytest.fixture
async def anonymous(clean: None, settings) -> AsyncIterator[httpx.AsyncClient]:
    from apps.api.main import create_app

    async for client in client_for(create_app(settings)):
        yield client
