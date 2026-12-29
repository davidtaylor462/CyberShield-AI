from pathlib import Path

import yaml

K8S = Path(__file__).resolve().parents[2] / "infrastructure" / "k8s"


def objects() -> dict[tuple[str, str], dict]:
    found = {}
    for path in sorted(K8S.rglob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if doc and doc["kind"] != "Kustomization":
                found[doc["kind"], doc["metadata"]["name"]] = doc
    return found


def pods() -> dict[str, dict]:
    kinds = ("Deployment", "StatefulSet", "Job")
    return {n: o["spec"]["template"]["spec"] for (k, n), o in objects().items() if k in kinds}


def test_every_pod_is_locked_down():
    assert set(pods()) == {"postgres", "migrate", "api", "dashboard"}
    users = {"postgres": 999, "migrate": 1000, "api": 1000, "dashboard": 101}
    for name, pod in pods().items():
        security = pod["securityContext"]
        assert security["runAsNonRoot"] is True, name
        assert security["runAsUser"] == users[name], name
        assert security["seccompProfile"]["type"] == "RuntimeDefault", name
        assert pod["automountServiceAccountToken"] is False, name
        for container in pod["containers"]:
            context = container["securityContext"]
            assert context["readOnlyRootFilesystem"] is True, name
            assert context["allowPrivilegeEscalation"] is False, name
            assert context["capabilities"]["drop"] == ["ALL"], name
            assert container["resources"]["requests"]["memory"], name
            assert container["resources"]["limits"]["memory"], name


def test_namespace_enforces_restricted():
    labels = objects()["Namespace", "cybershield"]["metadata"]["labels"]
    assert labels["pod-security.kubernetes.io/enforce"] == "restricted"


def test_everything_is_in_the_namespace():
    for (kind, name), found in objects().items():
        if kind != "Namespace":
            assert found["metadata"]["namespace"] == "cybershield", name


def test_api_runs_exactly_once():
    spec = objects()["Deployment", "api"]["spec"]
    assert spec["replicas"] == 1
    assert spec["strategy"]["type"] == "Recreate"


def test_only_database_workloads_see_the_owner_secret():
    seen = {
        name
        for name, pod in pods().items()
        for container in pod["containers"]
        for source in container.get("envFrom", [])
        if source["secretRef"]["name"] == "database-admin"
    }
    assert seen == {"postgres", "migrate"}
    api = pods()["api"]["containers"][0]
    assert [s["secretRef"]["name"] for s in api["envFrom"]] == ["api-env"]


def test_own_images_are_never_pulled():
    for name in ("migrate", "api", "dashboard"):
        container = pods()[name]["containers"][0]
        assert container["image"].endswith(":k8s"), name
        assert container["imagePullPolicy"] == "Never", name


def app(*names: str) -> dict:
    wanted = {"key": "app", "operator": "In", "values": [*names]}
    return {"podSelector": {"matchExpressions": [wanted]}}


def test_network_rules():
    policies = {n: o["spec"] for (k, n), o in objects().items() if k == "NetworkPolicy"}
    assert set(policies) == {
        "default-deny-ingress",
        "api-from-dashboard",
        "postgres-from-api-and-migrate",
        "dashboard-egress",
        "postgres-egress",
    }
    assert policies["default-deny-ingress"] == {"podSelector": {}, "policyTypes": ["Ingress"]}
    rule = policies["api-from-dashboard"]["ingress"][0]
    assert policies["api-from-dashboard"]["podSelector"] == {"matchLabels": {"app": "api"}}
    assert rule["from"] == [{"podSelector": {"matchLabels": {"app": "dashboard"}}}]
    assert rule["ports"] == [{"protocol": "TCP", "port": 8000}]
    rule = policies["postgres-from-api-and-migrate"]["ingress"][0]
    assert rule["from"] == [app("api", "migrate")]
    assert rule["ports"] == [{"protocol": "TCP", "port": 5432}]
    to_api, to_dns = policies["dashboard-egress"]["egress"]
    assert to_api["to"] == [{"podSelector": {"matchLabels": {"app": "api"}}}]
    assert to_api["ports"] == [{"protocol": "TCP", "port": 8000}]
    assert to_dns["to"][0]["namespaceSelector"] == {
        "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
    }
    assert {(p["protocol"], p["port"]) for p in to_dns["ports"]} == {("UDP", 53), ("TCP", 53)}
    assert policies["postgres-egress"]["egress"] == []


def test_probes():
    api = pods()["api"]["containers"][0]
    assert api["readinessProbe"]["httpGet"]["path"] == "/api/health"
    assert api["startupProbe"]["httpGet"]["path"] == "/api/health"
    assert "tcpSocket" in api["livenessProbe"]
