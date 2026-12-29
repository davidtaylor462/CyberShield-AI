# Deployment

Two ways to run it, both on your own machine. Docker Compose has everything; Kubernetes has the
core system (dashboard, API, database). Neither is meant for production.

## Kubernetes on minikube

Needs Docker with about 5 GB free for it, Python 3, and minikube 1.39 or later. The scripts use
the `kubectl` that minikube downloads, so yours does not matter.

| Command | Does |
|---|---|
| `make k8s-up` | creates or starts the `cybershield` profile, builds and loads the images, sets the secrets, migrates the database, waits until ready. Run it again after a change |
| `make k8s-open` | serves the dashboard at http://127.0.0.1:8088 until you press Ctrl-C |
| `make k8s-smoke` | runs one investigation and checks the deployment (below) |
| `make k8s-down` | stops the cluster and keeps its data |
| `make k8s-delete` | deletes the cluster and its data, after asking |

Every call names the `cybershield` context, and your current kubectl context is left as it is.

It runs **simulated** unless you say otherwise on the command line (the `LLM_MODE` in `.env` is
ignored here):

```bash
LLM_MODE=real make k8s-up    # needs ANTHROPIC_API_KEY in .env; every investigation costs money
```

Reputation keys from `.env` are copied into the cluster only in real mode.

### What is deployed

| Workload | Notes |
|---|---|
| `postgres` | StatefulSet with a 2 GB volume |
| `migrate` | Job, run by `make k8s-up`; with postgres the only holder of the owner password |
| `api` | one replica, never two: investigations run inside the process |
| `dashboard` | nginx serving the app and proxying `/api` |

The namespace enforces Kubernetes' `restricted` Pod Security level. Every container runs as a
numbered non-root user with a read-only filesystem, no capabilities and no service account token.
Network rules (enforced by Calico) deny incoming traffic except dashboard to API and API or
migration to postgres; the dashboard can call only the API and DNS, and postgres can call
nothing.

### What this does not protect against

- Secrets are stored in the cluster unencrypted. Anyone who controls Docker on the machine can
  read them.
- Traffic inside the cluster is not encrypted, and the API's outgoing traffic is not restricted.
- `kubectl port-forward` goes around the network rules.
- Images are not scanned or signed, and base images are named by tag, not digest.
- One shared API token, no user accounts, no TLS. Do not expose it to a network.

### The smoke test

The dashboard serves its page and reaches the API; a request without the token is refused; a
compromise scenario is investigated, its actions approved, and it completes; it is still there
after the API pod is replaced; the dashboard pod cannot reach postgres while the API pod can.

## Pipeline

[`ci.yml`](../.github/workflows/ci.yml), on every push:

1. Lint, type check and test the Python code; test, lint and build the dashboard.
2. On amd64 and arm64 runners: build the images, deploy them to a throwaway cluster with the
   same script as `make k8s-up`, and run the smoke test. Simulated; no model or reputation key.
3. On `main` only: publish **the images that were just tested** to GitHub's registry as
   `sha-<commit>` and `latest`, one tag covering both processor types. This job alone may write
   packages, and it checks out no code.

Actions are pinned to commits.

### Published images

```bash
IMAGES=published make k8s-up    # pulls `latest` instead of building
```

GitHub creates new packages as private. Until the owner changes that (package page → Package
settings → Change visibility; **making a package public cannot be undone**), pulling needs
`docker login ghcr.io`. A fork sets `IMAGE_REGISTRY=ghcr.io/<owner>`.

## Troubleshooting

| You see | Do |
|---|---|
| minikube 1.39 or later is needed | `brew upgrade minikube`, or see minikube's install page |
| the database was created with a different owner password | `make k8s-delete`, then `make k8s-up` (the data is lost) |
| start fails for lack of memory | give Docker more memory, or `make down` to stop the Compose stack |
| the cluster is not running | `make k8s-up` |
| pulling published images is denied | `docker login ghcr.io`, or leave out `IMAGES=published` |
