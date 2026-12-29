import base64
import json
import subprocess

import pytest
from sqlalchemy.engine import make_url

from scripts import k8s

ENV = {
    "POSTGRES_PASSWORD": "OWNERSECRET",
    "APP_DB_PASSWORD": "APPSECRET",
    "TOOLS_DB_PASSWORD": "TOOLSSECRET",
    "RESPONDER_DB_PASSWORD": "RESPONDERSECRET",
    "API_TOKEN": "TOKENSECRET",
    "ANTHROPIC_API_KEY": "MODELSECRET",
    "VIRUSTOTAL_API_KEY": "VTSECRET",
    "ABUSEIPDB_API_KEY": "ABSECRET",
    "OTX_API_KEY": "OTXSECRET",
    "INTERNAL_DOMAINS": "corp.example",
    "LLM_MODE": "real",
}
OUTSIDE = ("ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY")


class Recorder:
    """Stands in for subprocess.run."""

    def __init__(self):
        self.calls = []
        self.stdins = []
        self.version = "v1.39.0"
        self.image_id = "sha256:" + "a" * 64
        self.host = "Running"
        self.job = "Complete"
        self.logs = ""
        self.fail = None  # (word in argv, stderr)

    def __call__(self, argv, **options):
        self.calls.append(argv)
        self.stdins.append(options.get("input"))
        out, code, err = "", 0, ""
        if self.fail and self.fail[0] in argv:
            code, err = 1, self.fail[1]
        elif argv[:2] == ["minikube", "version"]:
            out = self.version + "\n"
        elif argv[:3] == ["docker", "image", "inspect"]:
            out = self.image_id + "\n"
        elif "status" in argv and "--format" in argv:
            out = self.host
            code = 0 if self.host == "Running" else 7
        elif "jsonpath" in " ".join(argv):
            out = self.job
        elif "logs" in argv:
            out = self.logs
        elif "kustomize" in argv:
            out = "image: cybershield-api:k8s\nimage: cybershield-dashboard:k8s\n"
        return subprocess.CompletedProcess(argv, code, out, err)

    def applied(self):
        return [s for s in self.stdins if s]


@pytest.fixture
def run(monkeypatch, tmp_path):
    recorder = Recorder()
    env = tmp_path / ".env"
    env.write_text("".join(f"{k}={v}\n" for k, v in ENV.items()))
    monkeypatch.setattr(k8s.subprocess, "run", recorder)
    monkeypatch.setattr(k8s, "ENV_FILE", env)
    monkeypatch.setattr(k8s.time, "sleep", lambda _: None)
    for name in ("LLM_MODE", "DEMO_MODE", "IMAGES", "IMAGE_REGISTRY"):
        monkeypatch.delenv(name, raising=False)
    return recorder


def data(manifest, name):
    items = {i["metadata"]["name"]: i["data"] for i in json.loads(manifest)["items"]}
    return {key: base64.b64decode(value).decode() for key, value in items[name].items()}


def test_secrets_are_sent_as_data_so_a_dropped_key_is_removed():
    # Server-side apply keeps a key that was first sent as stringData, even once it is left out.
    for item in json.loads(k8s.secrets_manifest(ENV, "real", "true"))["items"]:
        assert "data" in item and "stringData" not in item


def test_error_output_hides_encoded_secret_values(run):
    encoded = base64.b64encode(b"OWNERSECRET").decode()
    run.fail = ("--server-side", f"cannot apply {encoded} here")
    with pytest.raises(SystemExit) as stopped:
        k8s.main(["up"])
    assert encoded not in str(stopped.value)


def test_read_env_drops_inline_comments_as_compose_does(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "EMPTY=      # your own domains\n"
        "KEY=abc  # note\n"
        "HASH=p#ss\n"
        "QUOTED='a # b'  # note\n"
        "export EXPORTED=yes\n"
    )
    assert k8s.read_env(env) == {
        "EMPTY": "",
        "KEY": "abc",
        "HASH": "p#ss",
        "QUOTED": "a # b",
        "EXPORTED": "yes",
    }


def test_read_env_strips_quotes_and_keeps_equals_signs(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# comment\nA='one=two'\nB=\"x y\"\nC=plain\nD=\n")
    assert k8s.read_env(env) == {"A": "one=two", "B": "x y", "C": "plain", "D": ""}


def test_passwords_with_url_characters_are_encoded():
    manifest = k8s.secrets_manifest(ENV | {"APP_DB_PASSWORD": "p@s:s/w#d"}, "fake", "true")
    assert make_url(data(manifest, "api-env")["DATABASE_URL"]).password == "p@s:s/w#d"


def test_urls_point_at_the_cluster_database():
    admin = data(k8s.secrets_manifest(ENV, "fake", "true"), "database-admin")
    for name, role in (("MIGRATION_DATABASE_URL", "postgres"), ("DATABASE_URL", "app")):
        url = make_url(admin[name])
        assert (url.host, url.port, url.database, url.username) == (
            "postgres",
            5432,
            "cybershield",
            role,
        )


def test_the_api_never_gets_the_owner_password():
    api = data(k8s.secrets_manifest(ENV, "fake", "true"), "api-env")
    assert "OWNERSECRET" not in json.dumps(api)


def test_simulated_mode_sends_no_outside_keys():
    api = data(k8s.secrets_manifest(ENV, "fake", "true"), "api-env")
    assert not set(OUTSIDE) & set(api)
    assert api["LLM_MODE"] == "fake" and api["INTERNAL_DOMAINS"] == "corp.example"


def test_real_mode_includes_them():
    api = data(k8s.secrets_manifest(ENV, "real", "true"), "api-env")
    assert [api[n] for n in OUTSIDE] == [ENV[n] for n in OUTSIDE]


def test_real_mode_without_a_key_stops():
    with pytest.raises(SystemExit, match="ANTHROPIC_API_KEY"):
        k8s.secrets_manifest(ENV | {"ANTHROPIC_API_KEY": ""}, "real", "true")


def test_mode_comes_from_the_environment_not_the_env_file(run):
    k8s.main(["up"])
    secrets = next(s for s in run.applied() if '"Secret"' in s)
    assert data(secrets, "api-env")["LLM_MODE"] == "fake"
    assert "ANTHROPIC_API_KEY" not in data(secrets, "api-env")


def test_real_mode_says_it_costs_money(run, monkeypatch, capsys):
    monkeypatch.setenv("LLM_MODE", "real")
    k8s.main(["up"])
    assert "costs money" in capsys.readouterr().out


def test_no_secret_reaches_a_command_line(run, monkeypatch, capsys):
    monkeypatch.setenv("LLM_MODE", "real")
    k8s.main(["up"])
    argv = " ".join(word for call in run.calls for word in call)
    printed = capsys.readouterr().out
    for name, value in ENV.items():
        if "SECRET" in value:
            assert value not in argv and value not in printed, name


def test_error_output_hides_secret_values(run):
    run.fail = ("--server-side", "cannot apply OWNERSECRET here")
    with pytest.raises(SystemExit) as stopped:
        k8s.main(["up"])
    assert "***" in str(stopped.value) and "OWNERSECRET" not in str(stopped.value)


def test_every_kubectl_call_names_the_profile_and_context(run):
    k8s.main(["up"])
    kubectl = [call for call in run.calls if "kubectl" in call]
    assert kubectl
    for call in kubectl:
        assert call[:7] == "minikube -p cybershield kubectl -- --context cybershield".split()
    for call in run.calls:
        if call[0] == "minikube" and call[1] != "version":
            assert call[1:3] == ["-p", "cybershield"] or call[1:4] == ["start", "-p", "cybershield"]


def test_start_uses_calico_and_keeps_the_current_context(run):
    k8s.main(["up"])
    start = " ".join(next(c for c in run.calls if "start" in c))
    for flag in (
        "--driver docker",
        "--cni calico",
        "--kubernetes-version v1.37.0",
        "--cpus 4",
        "--memory 4g",
        "--keep-context",
    ):
        assert flag in start


def test_steps_run_in_order(run):
    k8s.main(["up"])
    words = [" ".join(c) for c in run.calls]
    order = [
        "start -p",
        "calico-node",
        "docker build",
        "image load",
        "--server-side",
        "kustomize",
        "rollout status statefulset/postgres",
        "delete job migrate",
        "get job migrate",
        "rollout restart deployment/api",
        "rollout status deployment/dashboard",
    ]
    positions = [next(i for i, w in enumerate(words) if part in w) for part in order]
    assert positions == sorted(positions)


def test_minikube_older_than_1_39_is_refused(run):
    run.version = "v1.36.0"
    with pytest.raises(SystemExit, match="1.39"):
        k8s.main(["up"])
    assert not any("start" in call for call in run.calls)


def test_a_changed_image_gets_a_new_tag(run):
    k8s.main(["up"])
    first = [s for s in run.applied() if "image:" in s]
    run.image_id, run.stdins = "sha256:" + "b" * 64, []
    k8s.main(["up"])
    second = [s for s in run.applied() if "image:" in s]
    assert "cybershield-api:k8s-" + "a" * 12 in "".join(first)
    assert "cybershield-api:k8s-" + "b" * 12 in "".join(second)


def test_an_unchanged_build_keeps_its_image_id(run):
    k8s.main(["up"])
    builds = [c for c in run.calls if c[:2] == ["docker", "build"]]
    assert builds and all("--provenance=false" in c for c in builds)


def test_the_first_database_image_pull_gets_ten_minutes(run):
    k8s.main(["up"])
    waits = [c for c in run.calls if "statefulset/postgres" in c]
    assert waits and "--timeout=600s" in waits[0]


def test_published_images_are_pulled_not_built(run, monkeypatch):
    monkeypatch.setenv("IMAGES", "published")
    k8s.main(["up"])
    words = [" ".join(c) for c in run.calls]
    assert "docker pull ghcr.io/davidtaylor462/cybershield-api:latest" in words
    assert not any(w.startswith("docker build") for w in words)


def test_wrong_owner_password_is_explained(run):
    run.job, run.logs = "Failed", 'FATAL: password authentication failed for user "postgres"'
    with pytest.raises(SystemExit, match="make k8s-delete"):
        k8s.main(["up"])


@pytest.mark.parametrize("command", ["open"])
def test_open_without_a_cluster_says_how_to_start_it(run, command):
    run.host = "Stopped"
    with pytest.raises(SystemExit, match="make k8s-up"):
        k8s.main([command])
    assert not any("port-forward" in call for call in run.calls)


def test_open_listens_on_this_machine_only(run):
    k8s.main(["open"])
    forward = " ".join(run.calls[-1])
    assert "port-forward --address 127.0.0.1 service/dashboard 8088:8080" in forward


def test_delete_asks_first(run, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "y")
    k8s.main(["delete"])
    assert run.calls == []
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    k8s.main(["delete"])
    assert run.calls == [["minikube", "-p", "cybershield", "delete"]]
