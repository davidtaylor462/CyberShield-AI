# Milestone 7: Kubernetes, deployment pipeline, final documentation

## Intent

The original brief asks for a "portfolio-ready deployment". A visitor to the public repository
should be able to see that the system deploys, run it on their own machine, and understand what
it does and what it has not been shown to do.

## Goals

- One command runs the core system on a local minikube cluster.
- Every push proves on a throwaway cluster that the images build, deploy and complete an
  investigation, on amd64 and arm64.
- A push to `main` that passes publishes exactly the tested images.
- Documentation that a first-time reader can follow without this history.

## Non-goals

- No hosted cluster, public URL, Ingress, TLS or user accounts.
- No Wazuh, Kafka, forwarder or Phoenix in Kubernetes. They stay in Docker Compose.
- No Helm, operators, autoscaling or GitOps.
- No second API replica. Investigations, alert intake and scheduling run inside the API process.
- No image scanning or signing.

## Anti-goals

- A green pipeline that did not exercise the deployed system.
- Documentation that implies real-model results that do not exist.
- A secret in git, in an image, or on a command line.

## Constraints

- No paid calls in the pipeline: `LLM_MODE=fake`, and the pipeline holds no model or reputation keys.
- The development machine is arm64 with 16 GB; Docker has about 7.6 GiB.
- The repository is public.
- Docker Compose keeps working as it does today.
- The owner makes all commits and pushes.

## Approaches

| Approach | Trade-off | Choice |
|---|---|---|
| Local cluster, proven in CI | Free and nothing exposed; no live demo link | **Chosen** |
| Hosted cluster | Live URL; monthly cost, and needs real logins, HTTPS and spending limits first | No |
| Kubernetes files only | Least work; nothing shows they work | No |

## Cluster

Plain manifests in `infrastructure/k8s/` with a `kustomization.yaml`, applied with `kubectl -k`.

| Object | Notes |
|---|---|
| Namespace `cybershield` | Pod Security Admission `restricted`, enforced |
| `postgres` StatefulSet, Service, volume claim | one replica, same image as Compose |
| `migrate` Job | the only workload besides postgres with the database owner password |
| `api` Deployment, Service `api` | one replica, `Recreate`, so two never run at once |
| `dashboard` Deployment, Service | nginx; `api` keeps the name nginx already proxies to |
| NetworkPolicies | deny all incoming by default; allow dashboard to api, api and migrate to postgres. Outgoing: dashboard only to api and DNS, postgres none, api unrestricted (real mode calls outside services) |

Every pod: non-root, read-only root filesystem with `emptyDir` where something must be written
(postgres needs its data volume and `/var/run/postgresql`), all capabilities dropped, no privilege
escalation, `RuntimeDefault` seccomp, no service account token, memory requests and limits (the
Compose limits are the starting values).

Probes: the API's readiness is `/api/health`, which checks the database. Its liveness is a TCP
check, so a database outage does not restart it. A startup probe allows for loading the
embedding model.

Two image changes: the API image names its user by number (1000, so existing Compose volumes
still match), and the dashboard moves to the unprivileged nginx image listening on 8080
(Compose's mapping changes to match; the address stays http://127.0.0.1:8080).

## Running it

| Command | Does |
|---|---|
| `make k8s-up` | creates or starts the minikube profile `cybershield` with Calico, builds and loads the images, creates the secrets, runs the migration, waits until ready |
| `make k8s-open` | forwards the dashboard to http://127.0.0.1:8088 |
| `make k8s-smoke` | runs the smoke test below |
| `make k8s-down` | stops the cluster, keeping its data |
| `make k8s-delete` | deletes the cluster and its data, after asking |

- Every `kubectl` call names the context `cybershield`, so another cluster is never touched.
- Simulated and demo mode are the default. Real mode needs `LLM_MODE=real` on the command line
  (the value in `.env` is ignored here) and `ANTHROPIC_API_KEY` in `.env`, and the script says
  that it costs money.
- Secrets are generated from `.env` (`make env`) and sent to `kubectl apply --server-side` on
  standard input. There are two: one for the API, one with the owner password for postgres and
  the migration.
- The reputation keys are copied into the cluster only in real mode, so a simulated cluster sends
  nothing outside. (This differs from Compose.) `INTERNAL_DOMAINS` is always copied.
- `make k8s-up IMAGES=published` pulls the images published for `latest` on the host, loads them
  into the cluster and skips the build, so a host registry login is enough.
- A rerun updates a running cluster: the old migration Job is removed and run again, then the API
  is restarted.
- Requires minikube 1.39 or later, the version on GitHub's runners (this machine has 1.36).
  The script checks and says so. The Kubernetes version is pinned in one place. The builder
  upgrades minikube here with Homebrew; no minikube cluster exists on this machine today.

## Smoke test

`scripts/k8s_smoke.py`, standard library only, used unchanged by the pipeline and by hand:

1. The dashboard serves its page and proxies `/api/health`.
2. A request without the token is refused.
3. The `compromised_account` scenario reaches "awaiting approval"; approving its actions
   completes it.
4. After the API pod is deleted and replaced, that investigation and its report are still there.
5. The dashboard pod cannot reach postgres, and the API pod can (so a failure to connect means
   the policy, not a broken test).

Any failure prints the pod states and logs, with no secret values.

## Pipeline

One workflow, extending `.github/workflows/ci.yml`:

1. `python` and `dashboard`: as today.
2. `cluster`, after both, on `ubuntu-24.04` and `ubuntu-24.04-arm`: build, deploy with the same
   script as `make k8s-up`, run the smoke test. Read-only permissions. On a push to `main` it
   saves the tested images as a short-lived workflow artifact.
3. `publish`, only on a push to `main`: loads those images, pushes them to
   `ghcr.io/<owner>/cybershield-api` and `-dashboard`, and joins the two architectures under the
   tags `sha-<commit>` and `latest`. It alone has `packages: write`, and it runs no repository
   code.

All actions are pinned by commit. Publishing runs one at a time.

GitHub creates new packages as private (from its documentation; not checked with a push). Making
them public is a one-time manual step for the owner, documented, and cannot be undone. Until
then `IMAGES=published` needs a registry login.

## Documentation

- `README.md`: rewritten around what it is, two or three screenshots, quick start (Compose),
  Kubernetes, pipeline badge, results, limits. Long optional sections move to `docs/`.
- `docs/deployment.md`: cluster, secrets, pipeline, publishing, troubleshooting.
- `docs/demo.md`: a short walkthrough of the scenarios with screenshots.
- `docs/architecture.md`, `threat_model.md`, `roadmap.md`: brought up to date, including the
  deployment and what its protections do not cover.
- Screenshots come from a simulated run and show the "simulated" mark.
- Results say "not measured on a real model" unless the owner has run `make eval` and supplies the
  numbers.

## Verification

- The smoke test passes on this machine's cluster (arm64).
- The pipeline jobs can only run once the owner pushes. They are handed over as untested; the
  owner pushes to `main` as usual, and failures are fixed from the run's logs. Nothing is
  published unless the cluster job passes.
- Each smoke check is seen to fail once when what it guards is removed (at least: the network
  policy, removing both rules that block it, and the token).
- Compose still starts and runs a scenario, and the existing tests pass.
- Unit tests cover the secret generation: no value on a command line, cluster host names in the URLs.

## Not included

A licence file. The repository has none, so others may read the code but have no permission to
reuse it. Which licence, if any, is the owner's decision.

## Left to the builder

File names within `infrastructure/k8s/`, resource figures, probe timings, the pinned Kubernetes
version, action versions, and the wording of the documentation.
