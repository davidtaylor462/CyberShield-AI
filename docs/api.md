# API

JSON over HTTP, under `/api`. Every route except health needs `Authorization: Bearer <token>`; the token comes from the environment. The server binds to localhost.

| Method and path | Purpose | Success |
|---|---|---|
| `GET /health` | liveness and database check | 200 |
| `POST /alerts` | submit an alert (`Alert` body) and start an investigation | 202 `{alert_id, investigation_id}` |
| `GET /investigations` | list, newest first, `limit` and `cursor`; each item says whether it is `simulated` | 200 |
| `GET /investigations/{id}` | status, verdict, risk, per-agent progress | 200 |
| `GET /investigations/{id}/report` | findings, evidence, timeline, uncertainties, next steps, downgrades, usage | 200 once saved; before that 409 while running |
| `POST /investigations/{id}/rerun` | investigate the same alert again | 202 |
| `GET /approvals` | actions waiting for a decision, oldest first | 200 |
| `GET /overview?range=24h\|7d\|30d\|all` | figures across investigations, by creation time (default `7d`): `total`, `simulated`, `waiting_approval` (every age, as on the approvals page), `failed`, `with_errors`, `by_verdict`, `by_severity`, `median_seconds_to_report`, `agents`, `models` (`cost_usd` null when the price is unknown). Evaluation runs are left out | 200, 422 |
| `GET /intake` | live alerts from Wazuh: `{"enabled": false}`, or `enabled`, `connected`, `limited`, `received`, `unreadable`, `expired`, `waiting`, `started_hour`, `per_hour`, `started_day`, `per_day` | 200 |
| `POST /approvals/{id}/decision` | `{"decision": "approve" or "reject", "note"}` | 200 `{investigation_id, remaining}`, 404, 409 |

- A repeated `(source, external_id)` returns 200 with the existing investigation.
- Errors: `{"error": {"code": "...", "message": "..."}}` with 401, 404, 409, 413 (body over 64 KB), 422, 429.
- An alert's `occurred_at` is an ISO 8601 string with a time zone, not a number. No text may contain the NUL character.
- Rate limit on `POST`: 10 per minute, in process. At most 2 investigations run at once; the rest wait as `queued`.
- The dashboard polls every 2 seconds while an investigation runs.

Milestone 1 dashboard: an investigation list with a "run scenario" button, and a detail page showing agent progress, verdict and risk, timeline, findings linked to their evidence, and uncertainties.

The "run scenario" button calls `POST /scenarios/{name}`, which loads that scenario's logs and assets and submits its alert. `GET /scenarios` lists the names. Both routes exist only when `DEMO_MODE=true`.

`GET /investigations/{id}` also returns `actions`, each with its advice, facts, decision, outcome, `decidable` and `manual_step`. Decisions have their own limit of 60 a minute. Evaluation runs take none.

The report also has `hunt` (starting points, events checked, the accounts and hosts found, or
null when no hunt ran), `techniques` on each finding (ID, name, tactic) and `reputation_sources`
(real sources that answered). Reports saved before milestone 3 have none of these.

## Marks

The owner's verdict on an investigation, which later investigations can recall.

| Route | Body | Answers |
|---|---|---|
| `PUT /api/investigations/{id}/mark` | `{"outcome": "real_attack" \| "false_alarm", "note"?: up to 500 characters}` | 200; 404 unknown; 409 no report yet, or an evaluation run |
| `DELETE /api/investigations/{id}/mark` | | 200, also when there was no mark; 404 unknown |

`GET /api/investigations/{id}` returns `mark` (`outcome`, `note`, `marked_at`, or null) and `markable`.

Each investigation's `alert` carries `source`; Wazuh alerts have `wazuh`. They arrive through
Kafka, not through `POST /alerts`, so the POST rate limit does not apply to them.
