import re
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
TEXT = WORKFLOW.read_text()


def workflow() -> dict:
    return yaml.safe_load(TEXT)


def jobs() -> dict:
    return workflow()["jobs"]


def steps(job: str) -> str:
    return yaml.safe_dump(jobs()[job]["steps"], width=1000)


def test_every_action_is_pinned_to_a_commit():
    used = [s["uses"] for job in jobs().values() for s in job["steps"] if "uses" in s]
    assert used
    for action in used:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), action


def test_only_publish_may_write_packages():
    assert workflow()["permissions"] == {"contents": "read"}
    allowed = {name: job["permissions"] for name, job in jobs().items() if "permissions" in job}
    assert allowed == {"publish": {"packages": "write"}}


def test_publish_runs_no_repository_code():
    text = steps("publish")
    assert "actions/checkout" not in text
    assert "scripts/" not in text and "make " not in text


def test_publish_only_on_main_after_the_cluster_jobs():
    publish = jobs()["publish"]
    assert publish["needs"] == ["cluster"]
    assert publish["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert publish["concurrency"] == {"group": "publish", "cancel-in-progress": False}


def test_cluster_jobs_run_on_both_architectures_after_the_tests():
    cluster = jobs()["cluster"]
    assert cluster["needs"] == ["python", "dashboard"]
    include = cluster["strategy"]["matrix"]["include"]
    assert {(i["runner"], i["arch"]) for i in include} == {
        ("ubuntu-24.04", "amd64"),
        ("ubuntu-24.04-arm", "arm64"),
    }
    text = steps("cluster")
    assert text.index("scripts/k8s.py up") < text.index("scripts/k8s_smoke.py")
    assert text.index("scripts/k8s_smoke.py") < text.index("docker save")


def test_pipeline_is_simulated_and_holds_no_model_key():
    assert set(re.findall(r"secrets\.(\w+)", TEXT)) <= {"GITHUB_TOKEN"}
    assert not re.search(r"LLM_MODE:\s*real", TEXT)
    assert "ANTHROPIC" not in TEXT
