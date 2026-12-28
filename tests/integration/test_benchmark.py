"""The benchmark command: what it asks, what it writes and what it refuses."""

import json
import os

import pytest

from agents.common.anthropic_client import model_for
from agents.common.fake_client import FakeModelClient
from evaluation import run as benchmark
from evaluation.measures import Run

TWO = ["--model", "claude-opus-5-6", "--model", "claude-sonnet-5-6"]


class StandIn(FakeModelClient):
    """Scripted answers reported as a real model's, with something measured."""

    def _result(self, agent, payload, value, output):
        result = super()._result(agent, payload, value, output)
        [call] = result.calls
        call.model, call.input_tokens, call.output_tokens = model_for(agent), 100, 10
        call.latency_ms = 5
        return result


def stand_in():
    return StandIn(FakeModelClient.from_scenarios()._script)


def test_using_sets_every_agent_and_restores(monkeypatch):
    monkeypatch.setenv("AGENT_MODEL_TRIAGE", "before")
    monkeypatch.delenv("AGENT_MODEL_RISK", raising=False)
    with benchmark.using("claude-sonnet-5-6"):
        assert os.environ["AGENT_MODEL_TRIAGE"] == "claude-sonnet-5-6"
        assert os.environ["AGENT_MODEL_RISK"] == "claude-sonnet-5-6"
    assert os.environ["AGENT_MODEL_TRIAGE"] == "before"
    assert "AGENT_MODEL_RISK" not in os.environ


@pytest.mark.parametrize("argv", [["--fake", "--publish"], ["--fake", *TWO]])
def test_options_that_would_mislead_are_refused(argv, monkeypatch):
    monkeypatch.setattr(benchmark, "evaluate", pytest.fail)
    with pytest.raises(SystemExit) as stopped:
        benchmark.main(argv)
    assert stopped.value.code == 2


@pytest.mark.parametrize("answer", ["no", "", EOFError()])
def test_declining_starts_nothing(answer, monkeypatch):
    def reply(_prompt):
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr("builtins.input", reply)
    monkeypatch.setattr(benchmark, "evaluate", pytest.fail)
    with pytest.raises(SystemExit) as stopped:
        benchmark.main(["--runs", "1"])
    assert stopped.value.code == 1


def test_the_question_says_how_much(monkeypatch):
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt: asked.append(prompt) or "yes")
    assert benchmark.confirm(60, ["claude-opus-5-6", "claude-sonnet-5-6"])
    for part in ("60 investigations", "claude-opus-5-6", "claude-sonnet-5-6", "costs money"):
        assert part in asked[0]


async def test_two_models_are_reported_side_by_side(clean, urls, monkeypatch, tmp_path, settings):
    monkeypatch.setattr(benchmark, "Settings", lambda: settings)
    monkeypatch.setattr(benchmark, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(benchmark, "PUBLISHED", tmp_path / "benchmarks.md")
    # The "real" mode, with scripted answers standing in for both models.
    monkeypatch.setattr(benchmark, "AnthropicModelClient", stand_in)
    models = ("claude-opus-5-6", "claude-sonnet-5-6")
    assert await benchmark.evaluate(1, False, ("log_injection",), models, publish=True)

    saved = json.loads(next((tmp_path / "results").glob("*.json")).read_text())
    assert [entry["model"] for entry in saved["models"]] == list(models)
    assert saved["runs_per_scenario"] == 1 and saved["scenarios"] == ["log_injection"]
    assert saved["models"][0]["summary"]["missed"] == 0
    published = (tmp_path / "benchmarks.md").read_text()
    for part in (*models, saved["generated_at"][:10], "1 scenario, 1 run each", "0 of 1"):
        assert part in published
    assert "Small sample" in published
    assert "| Models that answered | claude-opus-5-6 | claude-sonnet-5-6 |" in published


def test_a_single_model_is_named_only_when_every_agent_uses_it(monkeypatch):
    for name in list(os.environ):
        if name.startswith("AGENT_MODEL_"):
            monkeypatch.delenv(name)
    assert benchmark.configured_model() == "claude-opus-5-6"
    monkeypatch.setenv("AGENT_MODEL_RISK", "claude-sonnet-5-6")
    assert benchmark.configured_model() == "mixed"


def test_scripted_results_are_never_published(tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "PUBLISHED", tmp_path / "benchmarks.md")
    scripted = Run(
        "a",
        "attack",
        1,
        "completed",
        "malicious",
        "high",
        False,
        (),
        1.0,
        0,
        0,
        0.0,
        simulated=True,
    )
    with pytest.raises(ValueError, match="not published"):
        benchmark._publish([("m", [scripted])], 1, ("a",))
    assert not (tmp_path / "benchmarks.md").exists()
