# CyberShield AI: design

Status: **approved**. Date: 2026-12-24.

## Intent

A portfolio project that shows real agent engineering: a security alert goes in, Claude agents investigate it, and an evidence-backed report comes out. Later milestones add human-approved response actions.

## Goals (milestone 1)

- Submit a simulated alert and get a report on a dashboard page.
- Every conclusion cites stored evidence, and separates observed facts from hypotheses.
- Three reproducible scenarios: compromised account, legitimate travel (false positive), prompt injection planted in logs.
- Runs locally with Docker Compose on a Mac with about 8 GB given to Docker.
- Latency and token cost are recorded for every agent run.

## Non-goals (milestone 1)

Approval, response execution, verification, threat hunting, MITRE mapping, incident memory, real threat-intel APIs, Wazuh, Kafka, Redis, Kubernetes, Langfuse. All stay in the [roadmap](../../roadmap.md).

## Anti-goals

- A chatbot wrapped in a security theme.
- Confident verdicts that the evidence does not support.
- An LLM that can change anything in an environment.

## Constraints

- Stack as in the master specification, introduced when a milestone needs it.
- Claude API through the official `anthropic` Python SDK.
- Synthetic data only.
- The repository owner makes all commits and pushes; no branch changes.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| A. One thin investigation end to end | Reorders the original roadmap | **Chosen** |
| B. The nine phases as originally written | No complete demo until late | Rejected |
| C. All infrastructure first | Heavy on 8 GB, long wait for a working agent | Rejected |

## Design documents

| Topic | Document |
|---|---|
| Architecture, diagrams, repository structure | [architecture.md](../../architecture.md) |
| State schema and agent contracts | [agent_design.md](../../agent_design.md) |
| Database | [database.md](../../database.md) |
| API | [api.md](../../api.md) |
| Threat model | [threat_model.md](../../threat_model.md) |
| Roadmap and success criteria | [roadmap.md](../../roadmap.md) |

## Calls made that differ from or add to the master specification

1. The supervisor is code, not an LLM. The milestone 1 workflow is fixed, so routing is testable, free and cannot be talked into anything. An LLM planner can join with threat hunting.
2. The risk score is computed by code from factors the model rates.
3. A `malicious` verdict needs observed evidence from two different event categories. Reputation does not count.
4. Agents call the Anthropic SDK directly inside LangGraph nodes, without a LangChain model wrapper.
5. Default model `claude-opus-5-6`, configurable per agent. Sonnet 5.6 costs half as much; switch after measuring quality.
6. Incident reporting is a code-rendered report plus the model's summary from correlation, not a separate agent yet.

## Left to the builder

Module internals, test layout within `tests/`, dashboard styling, log fixture contents (within the scenario definitions).
