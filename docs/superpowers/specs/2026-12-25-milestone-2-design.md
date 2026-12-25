# CyberShield AI milestone 2: response with human approval

Status: **approved**. Date: 2026-12-25. Builds on the [milestone 1 design](2026-12-24-cybershield-ai-design.md) and the current code.

## Intent

After an investigation, the system proposes containment actions, an analyst approves or rejects each one, approved actions run in a simulated environment, and code checks that they took effect. It shows agent engineering where a model's judgement is useful but must not be able to do harm by itself.

## Goals

- Proposed actions for `malicious` and `suspicious` results, each tied to log evidence.
- Nothing runs without an analyst's approval of that exact action and target.
- The result of each action is checked against the environment, not taken from the executor.
- The whole flow works with the scripted client, with no API key.

## Non-goals

Real integrations, undoing actions, user accounts and roles, approval expiry or notifications, a second planning round after rejection, MITRE mapping, threat hunting.

## Anti-goals

- A model that can name a new action or target, run anything, or hide an option from the analyst.
- An "executed" mark that nobody checked.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| A. Code maps verdict and evidence to actions | Predictable and free; little agent engineering | Rejected |
| B. Code builds the candidates, Claude recommends among them | Cannot suggest anything outside the list | **Chosen** |
| C. Claude writes actions and targets, code validates | Flexible; planted log text could aim an action at the wrong target | Rejected |

## Workflow

```text
... correlation -> rules -> risk -> response planning -> save report and proposals
    -> pause for decisions -> execute approved -> verify -> end
```

One LangGraph graph per investigation, paused with an interrupt. With no candidates there is no pause and the investigation ends as it does today.

## Candidate actions (code)

Built only when the final verdict is `malicious` or `suspicious`, and only from the log events in log analysis's `suspicious_event_ids`. The alert's own fields and events that are merely cited or on the timeline create no target, so a benign event used as context cannot put the office address up for blocking.

| Action | Target | Effect in the simulation |
|---|---|---|
| `revoke_sessions` | user of a suspicious event | the user's sessions are ended |
| `reset_password` | user of a suspicious event | the user must set a new password |
| `block_ip` | source address of a suspicious event | the address is blocked |
| `isolate_host` | host of a suspicious event | the host is cut off the network |

Each candidate carries the evidence IDs that produced it, and facts for the analyst computed by code: the target's criticality, or "not in the inventory", and how many other stored events involve the target without being marked suspicious. One candidate per action and target.

In both attack scenarios this gives four candidates: the two user actions, the outside address and the server. The travel scenario gives none.

If the verdict qualifies but there is no suspicious event, the report says no action could be tied to a log event.

## Response planning agent

One structured call, no tools, effort `medium`, only when there are candidates. It gets the verdict, summary, findings, the suspicious events and the candidates, as untrusted data like every other agent.

It returns the usual `AgentOutput` fields plus one entry per candidate: `candidate_id`, `recommended`, `reason`, in priority order.

Code then drops unknown and repeated IDs. A candidate the model left out, or every candidate if the agent failed, is still shown, as "no recommendation". **The model advises; it cannot remove an option.** A failed planning agent makes the result partial and is reported.

## Approval

- Each candidate becomes a `response_actions` row. Its action, target and evidence are never changed: the `app` role may update only the decision, execution outcome (status and error), verification and timestamp columns.
- The analyst approves or rejects each action, recommended or not, with an optional note. A decision is final; deciding again returns 409.
- Evaluation runs (`resumable` false) take no decisions: their actions are left out of `GET /approvals`, a decision on one returns 409, and the detail page shows them without buttons. Otherwise every `make eval` would leave up to 24 items in the queue.
- The workflow resumes when no action is left undecided. So an approved action waits for the others; "Reject the rest" in the dashboard makes that one click.
- The investigation is `awaiting_approval` meanwhile. It holds no worker slot, survives restarts, and never times out.
- Database rows are the source of truth. The resume call only wakes the graph; the executor reads what was approved from the database. A restart between the last decision and execution therefore resumes correctly.
- Every proposal, decision, execution and verification is written to `audit_log`.

There is one shared API token, so the log records that a decision was made through the API, not by whom. That is accepted for this milestone.

## Execution

A new `response` MCP server is the only thing that can put an action into effect in the simulated environment. It has one tool, `execute_action(action_id)`, and takes nothing else: it reads the row itself and refuses unless that row is approved. It connects with a new `responder` database role that can read `response_actions` and `assets` and write `environment_state`. No agent is allowed to call it; the executor is plain code.

Actions run one at a time. Running one twice is harmless and reports "already in place". The executor saves each outcome, or the error, on the action's row; a failure does not stop the others.

`environment_state` holds what is in effect: target type, target, property, the action that set it, and when. No row means the default: sessions active, not blocked, not isolated. Loading a demo scenario clears the state for that scenario's targets, so each run starts clean. Scenario loading runs as `app`, which therefore gets `SELECT` and `DELETE` on this table, but no insert or update: it can reset the simulation, not change it.

To show why verification exists, an asset can be marked unresponsive (`assets.responds = false`): the server accepts the action and nothing changes. The `log_injection` scenario's database server is marked this way.

## Verification

Code, not a model. After execution it reads `environment_state` directly, without going through the response server, and marks each executed action `verified` or `not_verified`. This proves the simulated state changed. It does not prove an attacker was stopped, and the interface must not say so.

## Results

- Any failed or unverified action, or a failed agent, ends the investigation as `completed_partial`; otherwise `completed`. Rejecting everything is `completed`.
- A rejected or unverified action gets a fixed, code-written manual step per action type in the response section.
- The analysis report is not rewritten after the pause. Actions and their outcomes are separate data shown beside it.

## API, database, dashboard

- `GET /approvals`: undecided actions, oldest first.
- `POST /approvals/{id}/decision` with `{"decision": "approve" | "reject", "note": "..."}`: 200, 404 or 409 (already decided, or an evaluation run). Note at most 500 characters. Its own rate limit of 60 a minute, so deciding does not use up the alert limit.
- `GET /investigations/{id}` also returns the actions and their state.
- The report is readable whenever it has been saved, including while approved actions run. Today it returns 409 for any running investigation.
- Migration: tables `response_actions` and `environment_state`, column `assets.responds`, status `awaiting_approval`, role `responder`.
- Detail page: a response section above the report. Each action shows target, recommendation and reason, the facts above, its evidence, and buttons that name the action ("Approve isolating db-crm-01"). After decisions it shows outcome per action.
- A new approvals page lists what is waiting across investigations, and the investigation list shows the new status.

## Testing and evaluation

- Code rules get direct tests: candidate building, the planning output clean-up, the server refusing unapproved and unknown actions, the column permissions, resume after a restart at each step.
- The scripted client gets a planning answer per attack scenario; an end-to-end test approves, rejects and checks outcomes, including the unresponsive server.
- Evaluation stops at `awaiting_approval` and approves nothing. It expects no actions for travel, and for both attacks that `revoke_sessions` and `reset_password` are recommended.

## Calls made beyond the master specification

1. Verification and reporting are code, not agents.
2. Rejection produces a fixed manual step instead of an alternative plan from the model.
3. The analyst may approve an action the model did not recommend.

## Risks

- The milestone 1 agents have not run on a real model. Candidates depend on log analysis marking the right events, so poor marking gives wrong or missing actions.
- Planted text can still sway the recommendation. It cannot add a target, run anything or hide a candidate. It could get a benign event marked suspicious; the analyst then sees that target with its evidence and facts before approving.
- One extra model call for each `malicious` or `suspicious` investigation.

## Left to the builder

Module layout, exact column types, how the graph is resumed, dashboard styling, wording of the manual steps.
