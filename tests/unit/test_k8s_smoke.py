import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scripts import k8s_smoke as smoke


class Stub(BaseHTTPRequestHandler):
    routes: dict = {}
    posted: list = []

    def answer(self):
        key = (self.command, self.path)
        replies = self.routes.get(key, [(404, {})])
        code, body = replies.pop(0) if len(replies) > 1 else replies[0]
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))  # or the reply is lost
        self.posted.append(self.path)
        self.answer()

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(smoke.time, "sleep", lambda _: None)
    Stub.routes, Stub.posted = {}, []
    stub = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{stub.server_port}", Stub
    stub.shutdown()


def test_an_api_that_answers_without_a_token_fails_the_check(server):
    base, stub = server
    stub.routes["GET", "/api/investigations"] = [(200, {"items": []})]
    with pytest.raises(smoke.SmokeFailure, match="without a token"):
        smoke.check_token(base)


def test_a_failed_investigation_fails_at_once_with_its_status(server):
    base, stub = server
    stub.routes["POST", "/api/scenarios/compromised_account"] = [(202, {"investigation_id": "i1"})]
    stub.routes["GET", "/api/investigations/i1"] = [(200, {"status": "failed", "error": "boom"})]
    with pytest.raises(smoke.SmokeFailure, match="failed.*boom"):
        smoke.run_scenario(base, "t")


def test_scenario_approves_every_pending_action_then_waits_for_completion(server):
    base, stub = server
    actions = [
        {"id": "a1", "decision": None},
        {"id": "a2", "decision": "reject"},
        {"id": "a3", "decision": None},
    ]
    stub.routes["POST", "/api/scenarios/compromised_account"] = [(202, {"investigation_id": "i1"})]
    stub.routes["GET", "/api/investigations/i1"] = [
        (200, {"status": "running"}),
        (200, {"status": "awaiting_approval", "actions": actions}),
        (200, {"status": "running"}),
        (200, {"status": "completed"}),
    ]
    stub.routes["GET", "/api/investigations/i1/report"] = [(200, {})]
    for name in ("a1", "a3"):
        stub.routes["POST", f"/api/approvals/{name}/decision"] = [(200, {})]
    assert smoke.run_scenario(base, "t") == "i1"
    assert stub.posted[1:] == ["/api/approvals/a1/decision", "/api/approvals/a3/decision"]


def test_a_scenario_with_nothing_to_approve_fails(server):
    base, stub = server
    stub.routes["POST", "/api/scenarios/compromised_account"] = [(202, {"investigation_id": "i1"})]
    stub.routes["GET", "/api/investigations/i1"] = [
        (200, {"status": "awaiting_approval", "actions": []})
    ]
    with pytest.raises(smoke.SmokeFailure, match="no action"):
        smoke.run_scenario(base, "t")


class Network:
    """Stands in for kubectl: which (pod, port) connections succeed."""

    def __init__(self, open_to):
        self.open_to, self.calls = open_to, []

    def __call__(self, *args, stdin=None):
        self.calls.append(args)
        if args[:2] == ("get", "service"):
            return "10.0.0.1"
        pod = args[1].removeprefix("deployment/")
        port = 5432 if "5432" in " ".join(args) else 8000
        if (pod, port) not in self.open_to:
            raise SystemExit("cannot connect")
        return ""


EXPECTED = {("dashboard", 8000), ("api", 5432)}


def test_the_intended_network_passes(monkeypatch):
    monkeypatch.setattr(smoke.k8s, "kubectl", Network(EXPECTED))
    smoke.check_network()


def test_dashboard_reaching_postgres_fails_the_network_check(monkeypatch):
    monkeypatch.setattr(smoke.k8s, "kubectl", Network(EXPECTED | {("dashboard", 5432)}))
    with pytest.raises(smoke.SmokeFailure, match="dashboard pod reached postgres"):
        smoke.check_network()


@pytest.mark.parametrize("missing", sorted(EXPECTED))
def test_a_broken_control_fails_the_network_check(monkeypatch, missing):
    monkeypatch.setattr(smoke.k8s, "kubectl", Network(EXPECTED - {missing}))
    with pytest.raises(smoke.SmokeFailure, match="could not reach"):
        smoke.check_network()


def test_diagnostics_never_read_secrets(monkeypatch):
    seen = []
    monkeypatch.setattr(smoke.k8s, "kubectl", lambda *a, **_: seen.append(a) or "")
    smoke.diagnostics()
    assert seen and not any("secret" in word.lower() for call in seen for word in call)


def test_the_port_forward_is_stopped_after_a_failure(monkeypatch):
    stopped = []
    monkeypatch.setattr(smoke.k8s, "require_cluster", lambda: None)
    monkeypatch.setattr(smoke.k8s, "read_env", lambda _: {"API_TOKEN": "t"})
    monkeypatch.setattr(smoke, "diagnostics", lambda: None)
    monkeypatch.setattr(smoke, "start_forward", lambda: ("process", "http://127.0.0.1:1"))
    monkeypatch.setattr(smoke, "stop_forward", stopped.append)

    def fail(base):
        raise smoke.SmokeFailure("no page")

    monkeypatch.setattr(smoke, "check_page", fail)
    assert smoke.main() == 1
    assert stopped == ["process"]
