"""Traces of what each agent did, sent over OpenTelemetry. Off until configured.

Names, counts, times, models and error types are always recorded. Prompts, evidence,
tool arguments, answers and error messages are content, recorded only when asked.
"""

import json
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Literal

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import Span, Status, StatusCode

from intelligence.redact import redact

Kind = Literal["CHAIN", "AGENT", "LLM", "TOOL"]
MAX_CONTENT = 8000
EXPORT_TIMEOUT_SECONDS = 3

# A provider of our own: the global one can be set only once in a process.
_tracer: trace.Tracer = trace.NoOpTracer()
_content = False


class Active:
    """The span being recorded, or nothing at all while tracing is off."""

    def __init__(self, span: Span) -> None:
        self._span = span

    def set(self, attributes: Mapping[str, object]) -> None:
        for key, value in attributes.items():
            if value is not None:
                self._span.set_attribute(key, value)  # type: ignore[arg-type]

    def content(self, key: str, value: object) -> None:
        if _content and self._span.is_recording():
            self._span.set_attribute(key, _text(value))

    def error(self, kind: str, message: str = "") -> None:
        self._span.set_attribute("error.type", kind)
        description = _text(message) if _content and message else None
        self._span.set_status(Status(StatusCode.ERROR, description))


def _text(value: object) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return redact(text)[:MAX_CONTENT]


def parse_headers(headers: str) -> dict[str, str]:
    """`name=value,name2=value2`; a value may itself contain `=`."""
    pairs = (item.partition("=") for item in headers.split(","))
    return {name.strip(): value.strip() for name, separator, value in pairs if separator}


def configure(
    *,
    endpoint: str = "",
    headers: str = "",
    content: bool = False,
    exporter: SpanExporter | None = None,
) -> Callable[[], None]:
    """Start recording and return how to stop. A given `exporter` is used at once (tests)."""
    global _tracer, _content
    provider = TracerProvider(
        resource=Resource.create({"service.name": "cybershield"}), shutdown_on_exit=False
    )
    if exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    else:
        # Sent from a background thread, and dropped if the viewer does not take them.
        sender = OTLPSpanExporter(
            endpoint=endpoint,
            headers=parse_headers(headers) or None,
            timeout=EXPORT_TIMEOUT_SECONDS,
        )
        provider.add_span_processor(BatchSpanProcessor(sender))
    _tracer, _content = provider.get_tracer("cybershield"), content

    def stop() -> None:
        global _tracer, _content
        _tracer, _content = trace.NoOpTracer(), False
        provider.shutdown()

    return stop


@contextmanager
def span(name: str, kind: Kind, attributes: Mapping[str, object] | None = None) -> Iterator[Active]:
    # The library's own exception record would carry the message, so errors are ours.
    with _tracer.start_as_current_span(
        name, record_exception=False, set_status_on_exception=False
    ) as opened:
        active = Active(opened)
        active.set({"openinference.span.kind": kind, **(attributes or {})})
        try:
            yield active
        except Exception as error:
            active.error(type(error).__name__, str(error))
            raise


def current() -> Active:
    return Active(trace.get_current_span())
