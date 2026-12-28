import socket
import time

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from observability import tracing


@pytest.fixture
def traced():
    exporter = InMemorySpanExporter()
    stops = []

    def start(content=False):
        stops.append(tracing.configure(content=content, exporter=exporter))
        return exporter

    yield start
    for stop in stops:
        stop()


def test_nothing_is_recorded_until_configured():
    with tracing.span("x", "CHAIN") as active:
        active.set({"a": 1})
        active.content("input.value", "secret")
        active.error("Boom")


def test_content_is_left_out_unless_asked(traced):
    exporter = traced()
    with tracing.span("m", "LLM", {"llm.model_name": "simulated", "gone": None}) as active:
        active.content("input.value", "mreyes")
    [done] = exporter.get_finished_spans()
    assert dict(done.attributes) == {
        "openinference.span.kind": "LLM",
        "llm.model_name": "simulated",
    }


def test_content_is_redacted_and_cut(traced):
    exporter = traced(content=True)
    with tracing.span("m", "LLM") as active:
        active.content("input.value", {"key": "sk-ant-abc123", "pad": "x" * 20000})
    value = exporter.get_finished_spans()[0].attributes["input.value"]
    assert "sk-ant" not in value and "[redacted]" in value
    assert len(value) == tracing.MAX_CONTENT


@pytest.mark.parametrize("content", [False, True])
def test_an_error_message_is_content(traced, content):
    exporter = traced(content)
    with pytest.raises(ValueError), tracing.span("s", "TOOL"):
        raise ValueError("lookup failed for mreyes")
    [done] = exporter.get_finished_spans()
    assert done.status.status_code is StatusCode.ERROR
    assert done.attributes["error.type"] == "ValueError"
    assert not done.events  # the library's own exception record would carry the message
    assert ("mreyes" in str(done.status.description)) is content


def test_current_is_the_open_span(traced):
    exporter = traced()
    with tracing.span("outer", "AGENT"):
        tracing.current().error("AgentFailure", "refused")
    [done] = exporter.get_finished_spans()
    assert done.attributes["error.type"] == "AgentFailure"


def test_a_viewer_that_never_answers_blocks_nothing():
    with socket.create_server(("127.0.0.1", 0)) as silent:
        port = silent.getsockname()[1]
        stop = tracing.configure(endpoint=f"http://127.0.0.1:{port}/v1/traces")
        started = time.monotonic()
        with tracing.span("s", "CHAIN"):
            pass
        assert time.monotonic() - started < 0.5
        stop()
        assert time.monotonic() - started < 8


def test_header_values_may_contain_equals():
    assert tracing.parse_headers("Authorization=Basic abc==, x-id=1") == {
        "Authorization": "Basic abc==",
        "x-id": "1",
    }
