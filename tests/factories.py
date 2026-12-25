"""Small builders shared by tests."""

from contracts import Alert

EMPTY = {"findings": [], "uncertainties": [], "next_steps": []}
TRIAGE = EMPTY | {"category": "account_access", "initial_severity": "medium", "questions": []}


def alert(**overrides: object) -> Alert:
    values: dict[str, object] = {
        "source": "siem",
        "external_id": "a-1",
        "rule_name": "unfamiliar_login",
        "severity": "medium",
        "occurred_at": "2026-12-20T10:00:00Z",
        "user": "u1",
        "description": "d",
    }
    return Alert.model_validate(values | overrides)


class StubTools:
    """Stands in for the MCP servers in agent tests."""

    def __init__(self, **responses: object) -> None:
        self.responses, self.calls = responses, []

    async def call(self, agent: str, tool: str, args: dict) -> dict:
        self.calls.append((agent, tool, args))
        response = self.responses[tool]
        if isinstance(response, Exception):
            raise response
        return response  # type: ignore[return-value]


EVENT = {
    "id": "evt-1",
    "occurred_at": "2026-12-20T10:01:00Z",
    "category": "authentication",
    "user": "u1",
    "host": "h1",
    "source_ip": "198.51.100.23",
    "message": "Login failed.",
    "data": {},
}
ASSET = {"name": "u1", "type": "user", "owner": "u1", "criticality": 3, "privilege": 1}
SEARCH = {
    "tool": "search_events",
    "args": {"start": "2026-12-19T00:00:00Z", "end": "2026-12-21T00:00:00Z", "user": "u1"},
}
LOGS = EMPTY | {"suspicious_event_ids": []}
SEARCHED = {"calls": [SEARCH], "output": LOGS}
INTEL = EMPTY | {"assessments": []}
CORRELATION = EMPTY | {
    "verdict": "inconclusive",
    "confidence": "low",
    "timeline_event_ids": [],
    "summary": "s",
    "affected_users": [],
    "affected_hosts": [],
}
RATING = {"level": "low", "evidence_ids": []}
RISK = EMPTY | {"privilege": RATING, "data_sensitivity": RATING, "business_impact": "none"}
LATER = {"correlation": CORRELATION, "risk": RISK}
