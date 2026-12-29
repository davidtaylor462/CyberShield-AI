# Architecture

## The system

```mermaid
flowchart LR
    U[Analyst] --> D[React dashboard]
    S[Scenario script<br/>simulated SIEM] --> API
    D --> API[FastAPI]
    API --> R[Investigation runner<br/>in-process task]
    R --> G[LangGraph graph]
    G --> C[Claude API]
    G --> L[Logs MCP]
    G --> T[Threat intel MCP<br/>mock provider]
    T -. with a key, public indicators only .-> X[VirusTotal<br/>AbuseIPDB<br/>OTX]
    G --> A[Assets MCP]
    G -- approved actions only --> E[Response MCP<br/>simulated environment]
    E --> P
    API --> P[(PostgreSQL)]
    G --> P
    L --> P
    A --> P
```

## Live alerts (Compose profile `wazuh`)

```mermaid
flowchart LR
    L[watched log file] --> W[Wazuh manager] --> F[alerts.json] --> FW[forwarder] --> K[Kafka] --> IN[intake, inside api]
    IN --> E[(log_events)]
    IN --> G[(intake_groups)]
    G --> S[scheduler: settle, group, limits] --> R[investigation runner]
```

The forwarder keeps its place in the file and the API commits to Kafka only after the database,
so an outage delays alerts. Delivery is at least once; stable IDs make repeats harmless. When a
Wazuh investigation starts, code attaches the events around the alert that share its address,
user or host (at most 50).

## Traces (optional)

`observability` wraps OpenTelemetry and does nothing until `TRACE_ENDPOINT` is set. One trace is
one stretch of work: `investigation`, a span per graph step, and under it `model` and tool spans.
An investigation resumed after approval makes a second trace with the same `session.id`.
`make up-traces` adds Phoenix (Compose profile `traces`).

## Investigation workflow

```mermaid
flowchart TD
    I[Ingest and validate alert] --> TR[Triage]
    TR --> LA[Log analysis]
    TR --> TI[Threat intelligence]
    LA --> HU[Hunting<br/>code searches, Claude judges]
    TI --> HU
    HU --> CO[Correlation<br/>+ ATT&CK labels]
    CO --> V[Validate citations<br/>and verdict rules]
    V --> ME[Memory<br/>code matches marked incidents,<br/>Claude compares, code may raise]
    ME --> RS[Risk assessment]
    RS --> PL[Response planning<br/>code offers, Claude advises]
    PL -- no actions --> RP[Report]
    PL -- actions --> H{Analyst decides<br/>each action}
    H --> EX[Execute approved] --> VE[Verify] --> RP
```

Triage never ends an investigation early in milestone 1. A wrong early dismissal is the costliest mistake, and the false-positive scenario needs the full path.

## Boundaries

| Unit | Does | Depends on |
|---|---|---|
| `apps/api` | HTTP, auth, validation, starting investigations | `orchestration`, database |
| `orchestration` | Graph, state, routing, checkpoints | `agents` |
| `agents/*` | One prompt, one typed input and output each | model client, tool client |
| `mcp_servers/*` | Typed tools; all read-only except `response` | database or fixtures |
| `intelligence` | Citation validation, verdict rules, risk formula | nothing (pure functions) |

Agents never import each other. They communicate only through the state.

## Runtime

- Docker Compose: `postgres` (the `pgvector` image, so memory needs no swap later), `api`, `dashboard`. MCP servers run as stdio child processes of `api`, started for each tool call so a hung or crashed one cannot affect later calls.
- An investigation runs as an asyncio task. LangGraph checkpoints in PostgreSQL let the API resume unfinished investigations at startup. Live Wazuh alerts are queued through Kafka.

## Deployment

Docker Compose runs everything. The core system also runs on minikube
([deployment](deployment.md)):

```mermaid
flowchart LR
    B[browser] -- port-forward, localhost --> D[dashboard]
    D --> A[api, one replica] --> P[(postgres + volume)]
    M[migrate job] --> P
    A -. real mode .-> C[Claude API and reputation services]
```

The pipeline builds the images on amd64 and arm64, deploys them to a throwaway cluster, runs a
smoke test, and on `main` publishes the tested images.

## Technology

Python 3.12, `uv`, FastAPI, Pydantic, `anthropic`, LangGraph, `mcp`, SQLAlchemy, Alembic,
PostgreSQL with `pgvector`, OpenTelemetry. React, Vite, TypeScript, Tailwind. Exact versions are
in `uv.lock` and `apps/dashboard/package-lock.json`.

## Repository structure

```text
apps/api/            apps/dashboard/
agents/              alert_triage, log_analysis, threat_intelligence, attack_correlation,
                     risk_assessment, response_planning, hunting
orchestration/       graph.py, state.py, runner.py, checkpoints.py
mcp_servers/         logs, threat_intelligence, assets, response
contracts/           shared Pydantic types
database/            migrations and queries
intelligence/        evidence, correlation, risk_engine, response, report, hunting, attack, sharing
infrastructure/      docker, k8s, wazuh
scripts/             environment, cluster and smoke test
observability/       traces
forwarder/           Wazuh alerts to Kafka
evaluation/          datasets (the scenarios), evaluators
tests/               unit, integration, agents, end_to_end
docs/
```

One `pyproject.toml` for all Python code. The shared Claude client lives in `agents/common/`.
