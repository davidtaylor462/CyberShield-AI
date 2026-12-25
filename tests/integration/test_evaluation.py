"""An evaluation row passes only when every agent did its job."""

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from database.session import make_engine
from evaluation import scenarios
from evaluation.run import _one
from tests.conftest import TOKEN, client_for, make_settings


@pytest.mark.parametrize("agent", ["threat_intelligence", "risk"])
async def test_attack_run_with_a_failed_agent_fails(clean, urls, agent):
    from apps.api.main import create_app

    script = scenarios.load("compromised_account").fake_script
    model = FakeModelClient(script | {agent: AgentFailure("boom", [])})
    app = create_app(make_settings(urls, demo_mode=True), model_client=model)
    engine: AsyncEngine = make_engine(urls["app"])
    try:
        async for _ in client_for(app, token=TOKEN):
            row, passed = await _one(engine, app.state.runner, "compromised_account", 1)
    finally:
        await engine.dispose()

    assert not passed, row
    assert f"{agent}: boom" in row
