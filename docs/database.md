# Database

PostgreSQL, migrated with Alembic. All IDs are UUIDs except evidence IDs. All times are `timestamptz` in UTC.

```mermaid
erDiagram
    alerts ||--o{ investigations : has
    investigations ||--o{ evidence : collects
    investigations ||--o{ findings : produces
    investigations ||--o{ agent_runs : records
    investigations ||--o| reports : ends_with
```

| Table | Columns | Notes |
|---|---|---|
| `alerts` | id, source, external_id, severity, occurred_at, received_at, payload jsonb | unique (source, external_id) |
| `investigations` | id, alert_id, status, verdict, confidence, risk_score, severity, error, created_at, finished_at, resumable | resumable is false for evaluation runs; status: queued, running, awaiting_approval, completed, completed_partial, failed |
| `evidence` | investigation_id, id, kind, category, observed_at, summary, data jsonb | key (investigation_id, id) |
| `findings` | id, investigation_id, agent, statement, basis, confidence, evidence_ids text[] | |
| `agent_runs` | id, investigation_id, agent, model, input_tokens, output_tokens, latency_ms, stop_reason, error, started_at | cost is derived from tokens |
| `reports` | investigation_id, content jsonb, created_at | the API renders it |
| `audit_log` | id, at, actor, action, object_type, object_id, detail jsonb | insert only: the app role has no update or delete |
| `log_events` | id, occurred_at, category, user_name, host, source_ip, message, data jsonb | simulated telemetry; indexed on time, user, ip |
| `assets` | name, type, owner, criticality, privilege, responds | seeded; `responds` false makes the simulation ignore actions |
| `response_actions` | id, investigation_id, candidate_id, position, action, target_type, target, evidence_ids, facts, advice, decision, note, execution and verification outcome | the app role cannot change what was proposed |
| `environment_state` | target_type, target, property, action_id, set_at | the simulated environment; only the `responder` role inserts |

LangGraph's checkpoint tables are created and owned by `langgraph-checkpoint-postgres`.

Database roles: `app` for the API, `tools_ro` for the read-only MCP servers with `SELECT` on `log_events` and `assets`, and `responder` for the response server, which reads `response_actions` and `assets` and inserts into `environment_state`.

Milestone 3 adds no table: hunting results and technique labels are part of the report.

Milestone 4 adds `incident_memory`, one row per investigation the owner has marked: `outcome`,
`note`, `facts text[]` (users, hosts, addresses, domains, hashes, techniques), `content jsonb`, a
`vector(384)` embedding (pgvector; null if the model could not run), `simulated`, and `scope`
(`live`, or an evaluation run's own). Only the `app` role can read it.

Milestone 5 adds `intake_groups` (alerts waiting to be investigated, or already started: `key`,
`level`, `alert jsonb`, `first_seen`, `status`, `escalation`, `started_at`, `investigation_id`) and
`intake_counters` (`received`, `unreadable`, `expired`). Only the `app` role can read them. Wazuh
events are `log_events` rows whose id starts `wz-`; they are deleted after 30 days.
