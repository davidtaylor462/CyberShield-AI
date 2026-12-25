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
| `investigations` | id, alert_id, status, verdict, confidence, risk_score, severity, error, created_at, finished_at, resumable | resumable is false for evaluation runs; status: queued, running, completed, completed_partial, failed |
| `evidence` | investigation_id, id, kind, category, observed_at, summary, data jsonb | key (investigation_id, id) |
| `findings` | id, investigation_id, agent, statement, basis, confidence, evidence_ids text[] | |
| `agent_runs` | id, investigation_id, agent, model, input_tokens, output_tokens, latency_ms, stop_reason, error, started_at | cost is derived from tokens |
| `reports` | investigation_id, content jsonb, created_at | the API renders it |
| `audit_log` | id, at, actor, action, object_type, object_id, detail jsonb | insert only: the app role has no update or delete |
| `log_events` | id, occurred_at, category, user_name, host, source_ip, message, data jsonb | simulated telemetry; indexed on time, user, ip |
| `assets` | name, type, owner, criticality, privilege | seeded |

LangGraph's checkpoint tables are created and owned by `langgraph-checkpoint-postgres`.

Database roles: `app` for the API, and `tools_ro` for MCP servers with `SELECT` on `log_events` and `assets` only.

Later milestones add `approvals` and `response_actions` (milestone 2) and pgvector tables for incident and knowledge retrieval (milestone 4).
