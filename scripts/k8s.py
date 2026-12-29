"""Run CyberShield on a local minikube cluster: `python3 scripts/k8s.py up|open|down|delete`.

Standard library only, so it runs before anything is installed. Everything it does is in the
`cybershield` profile and context; another cluster is never touched.
"""

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
K8S = ROOT / "infrastructure" / "k8s"
NAME = "cybershield"  # profile, context and namespace
KUBERNETES = "v1.37.0"
MINIMUM_MINIKUBE = (1, 39)
REGISTRY = "ghcr.io/davidtaylor462"
IMAGES = {"cybershield-api": "api", "cybershield-dashboard": "dashboard"}
OUTSIDE_KEYS = ("ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY")
ROLES = (
    ("MIGRATION_DATABASE_URL", "postgres", "POSTGRES_PASSWORD"),
    ("DATABASE_URL", "app", "APP_DB_PASSWORD"),
    ("TOOLS_DATABASE_URL", "tools_ro", "TOOLS_DB_PASSWORD"),
    ("RESPONDER_DATABASE_URL", "responder", "RESPONDER_DB_PASSWORD"),
)

_hidden: set[str] = set()  # secret values, blanked out of any error text


def run(argv: list[str], stdin: str | None = None, show: bool = False) -> str:
    """Run a command. `show` lets its output through, for the slow ones."""
    try:
        done = subprocess.run(argv, input=stdin, text=True, capture_output=not show, cwd=ROOT)
    except FileNotFoundError:
        raise SystemExit(f"{argv[0]} is not installed") from None
    if done.returncode:
        said = done.stderr or done.stdout or ""
        for value in sorted(_hidden, key=len, reverse=True):
            said = said.replace(value, "***")
        raise SystemExit(f"`{' '.join(argv)}` failed\n{said}".rstrip())
    return done.stdout or ""


def minikube(*args: str, show: bool = False) -> str:
    return run(["minikube", "-p", NAME, *args], show=show)


def kubectl(*args: str, stdin: str | None = None) -> str:
    """The kubectl that matches the cluster, always against this cluster."""
    return run(["minikube", "-p", NAME, "kubectl", "--", "--context", NAME, *args], stdin=stdin)


def require_cluster() -> None:
    argv = ["minikube", "-p", NAME, "status", "--format", "{{.Host}}"]
    done = subprocess.run(argv, text=True, capture_output=True, cwd=ROOT)
    if done.stdout.strip() != "Running":
        raise SystemExit("The cluster is not running. Start it with `make k8s-up`.")


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text().splitlines():
        name, separator, value = line.partition("=")
        if not separator or name.lstrip().startswith("#"):
            continue
        if quoted := re.match(r"""\s*(['"])(.*?)\1\s*(?:#.*)?$""", value):
            value = quoted[2]
        else:  # a comment needs space before its `#`, as in Compose
            value = re.split(r"\s#", value)[0].strip()
        values[name.strip().removeprefix("export ").strip()] = value
    return values


def encoded(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def secrets_manifest(env: dict[str, str], llm_mode: str, demo_mode: str) -> str:
    """The two Secrets. The API's never holds the database owner's password."""
    required = [password for _, _, password in ROLES] + ["API_TOKEN"]
    if llm_mode == "real":
        required.append("ANTHROPIC_API_KEY")
    if missing := [name for name in required if not env.get(name)]:
        raise SystemExit(f".env lacks {', '.join(missing)} (`make env` adds the local secrets)")
    urls = {
        url: f"postgresql+psycopg://{role}:{quote(env[password], safe='')}@postgres:5432/{NAME}"
        for url, role, password in ROLES
    }
    api = {name: value for name, value in urls.items() if name != "MIGRATION_DATABASE_URL"}
    api |= {"API_TOKEN": env["API_TOKEN"], "LLM_MODE": llm_mode, "DEMO_MODE": demo_mode}
    names = ["INTERNAL_DOMAINS", *(OUTSIDE_KEYS if llm_mode == "real" else ())]
    api |= {name: env[name] for name in names if env.get(name)}
    admin = urls | {"POSTGRES_PASSWORD": env["POSTGRES_PASSWORD"]}
    secret_names = [password for _, _, password in ROLES] + ["API_TOKEN", *OUTSIDE_KEYS]
    _hidden.update(env[name] for name in secret_names if env.get(name))
    _hidden.update(urls.values())
    _hidden.update([encoded(value) for value in _hidden])
    # `data`, not `stringData`: server-side apply only removes a dropped key from the former.
    items = [
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": name, "namespace": NAME},
            "data": {name: encoded(value) for name, value in values.items()},
        }
        for name, values in (("api-env", api), ("database-admin", admin))
    ]
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def render(manifest: str, tags: dict[str, str]) -> str:
    for name, tag in tags.items():
        manifest = re.sub(rf"{name}:k8s(?![\w-])", tag, manifest)
    return manifest


def apply(manifest: str, *options: str) -> None:
    kubectl("apply", *options, "-f", "-", stdin=manifest)


def rollout(kind_and_name: str) -> None:
    # A new cluster downloads the database image first, about 700 MB.
    kubectl("rollout", "status", kind_and_name, "-n", NAME, "--timeout=600s")


def check_minikube() -> None:
    said = run(["minikube", "version", "--short"]).strip()
    version = tuple(int(part) for part in re.findall(r"\d+", said)[:2])
    if version < MINIMUM_MINIKUBE:
        raise SystemExit(f"minikube 1.39 or later is needed; this is {said or 'unknown'}")


def load_images(published: bool) -> dict[str, str]:
    """Put both images into the cluster, tagged by content so a change is rolled out."""
    tags = {}
    for name, part in IMAGES.items():
        local = f"{name}:k8s"
        if published:
            source = f"{os.environ.get('IMAGE_REGISTRY') or REGISTRY}/{name}:latest"
            run(["docker", "pull", source], show=True)
            run(["docker", "tag", source, local])
        else:
            dockerfile = f"infrastructure/docker/{part}.Dockerfile"
            build = ["docker", "build", "--provenance=false", "-f", dockerfile]
            run([*build, "-t", local, "."], show=True)
        identity = run(["docker", "image", "inspect", "--format", "{{.Id}}", local]).strip()
        tags[name] = f"{local}-{identity.removeprefix('sha256:')[:12]}"
        run(["docker", "tag", local, tags[name]])
        minikube("image", "load", tags[name], show=True)
    return tags


def migrate(tags: dict[str, str]) -> None:
    kubectl("delete", "job", "migrate", "-n", NAME, "--ignore-not-found", "--wait=true")
    apply(render((K8S / "migrate.yaml").read_text(), tags))
    ended = 'jsonpath={.status.conditions[?(@.status=="True")].type}'
    state = ""
    for _ in range(150):
        state = kubectl("get", "job", "migrate", "-n", NAME, "-o", ended)
        if "Complete" in state or "Failed" in state:
            break
        time.sleep(2)
    if "Complete" in state:
        return
    logs = kubectl("logs", "job/migrate", "-n", NAME, "--tail=30")
    if "password authentication failed" in logs:
        raise SystemExit(
            "The cluster's database was created with a different owner password than .env has "
            "now. `make k8s-delete` removes it and its data; then run `make k8s-up`."
        )
    raise SystemExit(f"The migration did not finish.\n{logs}")


def up() -> None:
    llm_mode = os.environ.get("LLM_MODE") or "fake"  # not .env, which defaults to real
    if llm_mode not in ("fake", "real"):
        raise SystemExit("LLM_MODE is `fake` or `real`")
    secrets = secrets_manifest(read_env(ENV_FILE), llm_mode, os.environ.get("DEMO_MODE") or "true")
    if llm_mode == "real":
        print("Real mode: every investigation calls the Claude API and costs money.")
    check_minikube()
    run(
        [
            *("minikube", "start", "-p", NAME, "--driver", "docker", "--cni", "calico"),
            *("--kubernetes-version", KUBERNETES, "--cpus", "4", "--memory", "4g"),
            "--keep-context",  # leave the current kubectl context alone
        ],
        show=True,
    )
    kubectl("rollout", "status", "daemonset/calico-node", "-n", "kube-system", "--timeout=300s")
    tags = load_images(os.environ.get("IMAGES") == "published")
    apply((K8S / "namespace.yaml").read_text())
    apply(secrets, "--server-side")  # keeps the values out of an annotation
    apply(render(kubectl("kustomize", str(K8S / "database")), tags))
    rollout("statefulset/postgres")
    migrate(tags)
    apply(render(kubectl("kustomize", str(K8S / "app")), tags))
    kubectl("rollout", "restart", "deployment/api", "-n", NAME)  # to read changed secrets
    rollout("deployment/api")
    rollout("deployment/dashboard")
    print("Ready. `make k8s-open` serves it; the token is API_TOKEN in .env.")


def open_dashboard() -> None:
    require_cluster()
    print("Dashboard: http://127.0.0.1:8088 (Ctrl-C to stop)", flush=True)
    forward = ["port-forward", "--address", "127.0.0.1", "service/dashboard", "8088:8080"]
    minikube("kubectl", "--", "--context", NAME, "-n", NAME, *forward, show=True)


def down() -> None:
    minikube("stop", show=True)


def delete() -> None:
    if input("Delete the cluster and all its data? Type yes: ").strip() != "yes":
        print("Nothing was deleted.")
        return
    minikube("delete", show=True)


def main(argv: list[str]) -> None:
    commands = {"up": up, "open": open_dashboard, "down": down, "delete": delete}
    if len(argv) != 1 or argv[0] not in commands:
        raise SystemExit(f"usage: k8s.py {'|'.join(commands)}")
    commands[argv[0]]()


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
