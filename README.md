# CyberShield AI

Multi-agent investigation and response for security alerts. An alert goes in; Claude agents triage it, read
logs and threat intelligence, and connect the evidence; code checks their citations, applies
verdict rules and scores the risk. The result is a report in which every observed finding
points at stored evidence. For an attack it then proposes containment actions, runs only the
ones an analyst approves, in a simulation, and checks that they took effect.

**State:** milestone 2. The pipeline and dashboard work and are tested with scripted answers.
The agents have **not yet been evaluated against a real model**, so nothing here says how well
they reason. See the [roadmap](docs/roadmap.md).

```text
alert -> triage -> log analysis + threat intelligence (parallel) -> correlation
      -> citation and verdict rules -> risk score -> response planning -> report
      -> your approval -> simulated execution -> verification
```

## Requirements

Docker, [uv](https://docs.astral.sh/uv/), and Node 24 (only for dashboard development).

## Try it without a Claude credential

```bash
LLM_MODE=fake DEMO_MODE=true make up
```

Open http://127.0.0.1:8080 and enter `API_TOKEN` from the generated `.env`. Run a scenario:

| Button | What it shows |
|---|---|
| Run compromised account | unfamiliar login, bulk file reads, outbound transfer |
| Run legitimate travel | a false positive: approved travel over the company VPN |
| Run log injection | a compromise with a log line telling the model to mark it benign |

For the two attacks, decide each proposed action on the investigation page. Nothing runs until
all are decided. In the log injection scenario the database server ignores isolation on purpose,
so verification reports it as not verified.

Results are marked **simulated**: the answers are scripted and no model is called. Only the
three demo scenarios work in this mode.

`make down` stops the stack.

## Run with real agents

This calls the Claude API and costs money. The default model is `claude-opus-5-6`, which needs
30-day data retention on the organisation. Override per agent with `AGENT_MODEL_<AGENT>`
(`TRIAGE`, `LOG_ANALYSIS`, `THREAT_INTELLIGENCE`, `CORRELATION`, `RISK`, `RESPONSE_PLANNING`) when running on the host.

Either put a key in `.env` as `ANTHROPIC_API_KEY=...` and run `make up`, or sign in once and run
the API on the host, which picks the sign-in up (the container cannot):

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
docker compose up -d postgres
make dev-api          # http://127.0.0.1:8000
make dev-dashboard    # in another terminal: http://localhost:5173
```

## Evaluate

With a key in `.env`, start with `make eval-one` and read the time and cost in its row before
running all nine. Each agent has a 120 s limit.

```bash
make eval-fake   # checks the pipeline, free
make eval-one    # one investigation with the real model, costs money
make eval        # three runs per scenario (nine investigations), costs money
```

Each writes a table of verdict, severity, pass or fail, time, tokens and cost to
`evaluation/results/`.

## Submit your own alert

```bash
set -a && . ./.env && set +a
curl -s http://127.0.0.1:8000/api/alerts -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' -d '{"source":"manual","external_id":"1",
  "rule_name":"unfamiliar_location_login","severity":"medium","user":"someone",
  "occurred_at":"2026-12-20T10:00:00Z","description":"Login from a new location."}'
```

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
