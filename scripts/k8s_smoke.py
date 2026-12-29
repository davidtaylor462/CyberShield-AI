"""Check the running cluster end to end: `python3 scripts/k8s_smoke.py`.

Standard library only; the pipeline and a person run exactly this.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import k8s  # noqa: E402

SCENARIO = "compromised_account"
TIMEOUT = 180  # seconds, for an investigation or for the API to come back


class SmokeFailure(Exception):
    pass


def request(base: str, path: str, token: str = "", body: dict | None = None) -> tuple[int, bytes]:
    """GET, or POST when there is a body. Status 0 means nothing answered."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    try:
        made = urllib.request.Request(base + path, data=data, headers=headers)
        with urllib.request.urlopen(made, timeout=15) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as refused:
        return refused.code, refused.read()
    except (urllib.error.URLError, OSError):
        return 0, b""


def expect(wanted: int, base: str, path: str, token: str = "", body: dict | None = None) -> bytes:
    code, content = request(base, path, token, body)
    if code != wanted:
        raise SmokeFailure(f"{path} answered {code}, not {wanted}")
    return content


def check_page(base: str) -> None:
    if b'id="root"' not in expect(200, base, "/"):
        raise SmokeFailure("the dashboard page is not the app")
    expect(200, base, "/api/health")


def check_token(base: str) -> None:
    code, _ = request(base, "/api/investigations")
    if code != 401:
        raise SmokeFailure(f"a request without a token answered {code}, not 401")


def wait_for(base: str, token: str, investigation_id: str, wanted: str) -> dict:
    found: dict = {}
    for _ in range(TIMEOUT):
        content = expect(200, base, f"/api/investigations/{investigation_id}", token)
        found = json.loads(content)
        if found["status"] == wanted:
            return found
        if found["status"] == "failed":
            raise SmokeFailure(f"the investigation failed: {found.get('error')}")
        time.sleep(1)
    raise SmokeFailure(f"the investigation is still {found.get('status')}, not {wanted}")


def run_scenario(base: str, token: str) -> str:
    """Investigate, approve every proposed action, and see it complete."""
    content = expect(202, base, f"/api/scenarios/{SCENARIO}", token, body={})
    investigation_id = json.loads(content)["investigation_id"]
    waiting = wait_for(base, token, investigation_id, "awaiting_approval")
    pending = [action for action in waiting["actions"] if action["decision"] is None]
    if not pending:
        raise SmokeFailure("there is no action to approve")
    for action in pending:
        path = f"/api/approvals/{action['id']}/decision"
        expect(200, base, path, token, body={"decision": "approve", "note": "smoke test"})
    wait_for(base, token, investigation_id, "completed")
    expect(200, base, f"/api/investigations/{investigation_id}/report", token)
    return investigation_id


def check_kept(base: str, token: str, investigation_id: str) -> None:
    """Replace the API pod; what it had stored must still be there."""
    k8s.kubectl("delete", "pod", "-l", "app=api", "-n", k8s.NAME, "--wait=true")
    k8s.rollout("deployment/api")
    for _ in range(TIMEOUT):
        if request(base, "/api/health")[0] == 200:
            break
        time.sleep(1)
    wait_for(base, token, investigation_id, "completed")
    expect(200, base, f"/api/investigations/{investigation_id}/report", token)


def reaches(pod: str, address: str, port: int) -> bool:
    if pod == "dashboard":
        probe = ["nc", "-z", "-w", "3", address, str(port)]
    else:
        code = f"import socket; socket.create_connection(('{address}', {port}), 3)"
        probe = ["python", "-c", code]
    try:
        k8s.kubectl("exec", f"deployment/{pod}", "-n", k8s.NAME, "--", *probe)
    except SystemExit:
        return False
    return True


def check_network() -> None:
    """By address, so that a name that does not resolve cannot look like a block."""
    address = "jsonpath={.spec.clusterIP}"
    api, postgres = (
        k8s.kubectl("get", "service", name, "-n", k8s.NAME, "-o", address).strip()
        for name in ("api", "postgres")
    )
    # The controls come first: without them "cannot reach" proves nothing.
    if not reaches("dashboard", api, 8000):
        raise SmokeFailure("the dashboard pod could not reach the API")
    if not reaches("api", postgres, 5432):
        raise SmokeFailure("the API pod could not reach postgres")
    if reaches("dashboard", postgres, 5432):
        raise SmokeFailure("the dashboard pod reached postgres; the network rules do not hold")


def diagnostics() -> None:
    wanted: list[tuple[str, ...]] = [("get", "pods"), ("describe", "pods")]
    for workload in ("deployment/api", "deployment/dashboard", "statefulset/postgres"):
        wanted.append(("logs", workload, "--tail=100"))
    wanted.append(("logs", "job/migrate", "--tail=100"))
    for command in wanted:
        print(f"\n--- {' '.join(command)}")
        try:
            print(k8s.kubectl(*command, "-n", k8s.NAME))
        except SystemExit as failure:
            print(failure)


def start_forward() -> tuple[subprocess.Popen, str]:
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    command = ["minikube", "-p", k8s.NAME, "kubectl", "--", "--context", k8s.NAME, "-n", k8s.NAME]
    command += ["port-forward", "--address", "127.0.0.1", "service/dashboard", f"{port}:8080"]
    # Its own group: minikube runs kubectl as a child, and both must stop.
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, start_new_session=True)
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        if request(base, "/")[0] == 200:
            break
        time.sleep(1)
    return process, base


def stop_forward(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    process.wait(timeout=10)


def main() -> int:
    k8s.require_cluster()
    token = k8s.read_env(k8s.ENV_FILE)["API_TOKEN"]
    process, base = start_forward()
    try:
        check_page(base)
        print("ok  the dashboard serves its page and reaches the API")
        check_token(base)
        print("ok  a request without the token is refused")
        investigation_id = run_scenario(base, token)
        print(f"ok  {SCENARIO} was investigated, approved and completed")
        check_kept(base, token, investigation_id)
        print("ok  it is still there after the API pod was replaced")
        check_network()
        print("ok  the dashboard pod cannot reach postgres; the API pod can")
    except (SmokeFailure, SystemExit) as failure:
        print(f"FAILED  {failure}")
        diagnostics()
        return 1
    finally:
        stop_forward(process)
    return 0


if __name__ == "__main__":
    sys.exit(main())
