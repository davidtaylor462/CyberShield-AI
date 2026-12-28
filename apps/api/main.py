"""Application factory."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI

from agents.common.anthropic_client import AnthropicModelClient
from agents.common.client import ModelClient
from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient
from apps.api.auth import require_token
from apps.api.errors import install_handlers
from apps.api.intake import KafkaSource, Source, consume, schedule
from apps.api.limits import DECISIONS_PER_MINUTE, BodyLimit, RateLimiter
from apps.api.redaction import install_redaction
from apps.api.routes import alerts, approvals, health, investigations, marks, scenarios
from apps.api.routes import intake as intake_routes
from apps.api.routes import overview as overview_routes
from apps.api.settings import Settings
from database.session import make_engine
from intelligence.memory import embed
from observability import tracing
from orchestration.checkpoints import checkpointer
from orchestration.graph import Deps, build_graph
from orchestration.intake import Intake
from orchestration.memory import DatabaseMemoryStore
from orchestration.response import DatabaseActionStore
from orchestration.runner import Runner, recorder


def create_app(
    settings: Settings | None = None,
    *,
    model_client: ModelClient | None = None,
    embedder: embed.Embedder | None = None,
    message_source: Source | None = None,
) -> FastAPI:
    """Build the API. Tests pass their own settings, model client, embedder and source."""
    settings = settings or Settings()  # type: ignore[call-arg]
    install_redaction()
    if model_client is None:
        fake = settings.llm_mode == "fake"
        model_client = FakeModelClient.from_scenarios() if fake else AnthropicModelClient()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings.database_url)
        app.state.engine = engine
        model = embedder or embed.default_embedder(settings.model_cache, settings.model_offline)
        if isinstance(model, embed.FastEmbedder):
            model.warm()  # so a first-use download is under way before anything is marked
        app.state.memory = DatabaseMemoryStore(engine, model, settings.internal_domain_list())
        source = message_source
        if source is None and settings.kafka_bootstrap:
            source = KafkaSource(settings.kafka_bootstrap, settings.intake_topic)
        app.state.message_source = source
        app.state.intake = Intake(engine, settings.intake_limits()) if source else None
        stop_tracing = None
        if settings.trace_endpoint:
            stop_tracing = tracing.configure(
                endpoint=settings.trace_endpoint,
                headers=settings.trace_headers.get_secret_value(),
                content=settings.trace_content,
            )

        try:
            async with (
                checkpointer(settings.database_url) as saver,
                McpToolClient(
                    settings.tools_database_url,
                    settings.responder_database_url,
                    sources=settings.sources(),
                ) as tools,
            ):
                deps = Deps(
                    model_client,
                    tools,
                    recorder(engine),
                    DatabaseActionStore(engine),
                    settings.internal_domain_list(),
                    memory=app.state.memory,
                    simulated=isinstance(model_client, FakeModelClient),
                )
                graph = build_graph(deps, saver)
                app.state.tools = tools
                app.state.runner = Runner(engine, graph)
                await app.state.runner.resume_unfinished()
                loops = []
                if source is not None:
                    loops = [
                        asyncio.create_task(consume(source, app.state.intake)),
                        asyncio.create_task(schedule(app.state.intake, app.state.runner)),
                    ]
                try:
                    yield
                finally:
                    for task in loops:
                        task.cancel()
                    await asyncio.gather(*loops, return_exceptions=True)
                    if source is not None:
                        await source.stop()
                    await app.state.runner.stop()
        finally:
            if stop_tracing:
                await asyncio.to_thread(stop_tracing)  # sends what is left, briefly
            await engine.dispose()

    app = FastAPI(title="CyberShield AI", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.model = model_client
    app.state.limiter = RateLimiter()
    app.state.decision_limiter = RateLimiter(DECISIONS_PER_MINUTE)
    app.add_middleware(BodyLimit)
    install_handlers(app)

    protected = APIRouter(dependencies=[Depends(require_token)])
    protected.include_router(investigations.router)
    protected.include_router(alerts.router)
    protected.include_router(approvals.router)
    protected.include_router(marks.router)
    protected.include_router(intake_routes.router)
    protected.include_router(overview_routes.router)
    if settings.demo_mode:
        protected.include_router(scenarios.router)
    app.include_router(health.router, prefix="/api")
    app.include_router(protected, prefix="/api")
    return app
