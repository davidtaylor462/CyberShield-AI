# CyberShield AI

[![ci](https://github.com/davidtaylor462/CyberShield-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/davidtaylor462/CyberShield-AI/actions/workflows/ci.yml)

Multi-agent investigation and response for security alerts. An alert goes in; Claude agents
triage it, read logs and threat intelligence, hunt for other accounts and machines hit by the
same attack, and connect the evidence, labelled with MITRE ATT&CK techniques; code checks their
citations, applies verdict rules and scores the risk. Every observed finding in the report points
at stored evidence. For an attack it proposes containment actions, runs only the ones an analyst
approves, in a simulation, and checks that they took effect.

```text
alert -> triage -> log analysis + threat intelligence (parallel) -> hunting -> correlation
      -> citation and verdict rules -> risk score -> response planning -> report
      -> your approval -> simulated execution -> verification
```

**What is proven and what is not:** the pipeline, dashboard and safety checks work and are tested
with scripted answers. How well the agents reason is **not measured on a real model**.

![A simulated investigation: verdict, risk and actions waiting for approval](docs/images/investigation.png)

## Quick start

Needs Docker and Python 3. No Claude credential, and no cost:

```bash
LLM_MODE=fake DEMO_MODE=true make up
```

Open http://127.0.0.1:8080, enter `API_TOKEN` from the generated `.env`, and press **Run
compromised account**. The [demo walkthrough](docs/demo.md) goes through it and the other nine
scenarios. `make down` stops everything.

## Kubernetes

```bash
make k8s-up      # minikube 1.39 or later
make k8s-open    # http://127.0.0.1:8088
```

Locked-down pods and network rules. The pipeline is set up to run the same script and a smoke
test on every push. See [deployment](docs/deployment.md).

## Run with real agents

This calls the Claude API and costs money. The default model is `claude-opus-5-6`, which needs
30-day data retention on the organisation. Override per agent with `AGENT_MODEL_<AGENT>`
(`TRIAGE`, `LOG_ANALYSIS`, `THREAT_INTELLIGENCE`, `HUNTING`, `CORRELATION`, `RISK`,
`RESPONSE_PLANNING`, `MEMORY`) when running on the host.

Either put a key in `.env` as `ANTHROPIC_API_KEY=...` and run `make up`, or sign in once and run
the API on the host, which picks the sign-in up (the container cannot). That needs
[uv](https://docs.astral.sh/uv/) and Node 24:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
docker compose up -d postgres
make dev-api          # http://127.0.0.1:8000
make dev-dashboard    # in another terminal: http://localhost:5173
```

## Evaluate and benchmark


Ten scenarios: five attacks and five harmless cases that look alarming. With a key in `.env`,
start with `make eval-one` and read the time and cost in its row before running more. Each
agent has a 120 s limit. Every command that calls a model says how many investigations it is
about to run and waits for `yes` (`--yes` skips the question).

```bash
make eval-fake     # checks the pipeline with scripted answers, free
make eval-one      # one investigation with the real model
make benchmark     # three runs per scenario (thirty investigations)
make benchmark ARGS="--model claude-opus-5-6 --model claude-sonnet-5-6"   # compare two
```

Results report **missed attacks** and **false alarms** separately, as counts, with failed runs
apart from both, plus time, tokens, cost and the scenarios whose verdict changed between runs.
They go to `evaluation/results/` as a table and as JSON. `ARGS=--publish` also writes
`docs/benchmarks.md`. Scripted runs check the plumbing only and cannot be published: no
real-model numbers have been measured for this repository yet.

## More

- [Using it](docs/usage.md): incident memory, attack graph and overview, traces, reputation
  sources, live alerts from Wazuh, submitting your own alert
- [Architecture](docs/architecture.md), [agent design](docs/agent_design.md), [API](docs/api.md),
  [database](docs/database.md), [threat model](docs/threat_model.md), [roadmap](docs/roadmap.md)

## Develop


```bash
make env && docker compose up -d postgres   # make env also adds variables an older .env lacks
uv sync && (cd apps/dashboard && npm ci)
make test lint
```

Tests use their own database and never call the Claude API.

## Limits


Built for synthetic data on one machine, not for production. A model can still be misled by
convincing false telemetry or by injected text that breaks no rule, so verdicts are advice to
an analyst. Actions change only a simulated environment, and "verified" means that state
changed, not that an attacker was stopped. One shared token means the log cannot say who
approved. Details: [threat model](docs/threat_model.md),
[architecture](docs/architecture.md), [agent design](docs/agent_design.md), [API](docs/api.md).

Technique names are from MITRE ATT&CK 20.2. © 2026 The MITRE Corporation. This work is reproduced
and distributed with the permission of The MITRE Corporation.
