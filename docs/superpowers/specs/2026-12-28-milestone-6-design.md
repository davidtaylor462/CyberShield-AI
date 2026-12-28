# Milestone 6: See what the system did, and measure how well

Status: proposed, 2026-12-28. Choices marked **(my call)** were made by the author and have not been
agreed; everything under Approaches marked "picked by you" has.

## Intent

The system investigates, proposes responses, remembers past incidents and takes live alerts. Most of
that is invisible: the dashboard is a list and a report. This milestone makes it visible to three
readers: an analyst (who is connected to what in this incident, and how the whole queue looks), a
developer (what each agent did, in what order, with which tools, and where the time went), and someone
judging the project (how often it is right, what it costs, with numbers that can be trusted).

That the main audience is someone judging a portfolio project is the author's reading, not a stated
requirement.

## Goals

1. An **attack graph** on each investigation: source addresses, accounts and hosts, and how the
   evidence connects them.
2. An **overview page** across all investigations.
3. **Traces** of every investigation, sent over OpenTelemetry to a local viewer, and by changing
   settings to Langfuse Cloud.
4. **Benchmarks** that report missed attacks and false alarms separately, with time and cost, and can
   compare models.

## Non-goals

- Self-hosted Langfuse, metrics or log pipelines (Prometheus, Grafana, OpenTelemetry metrics/logs),
  alerting on the platform's own health.
- Tracing inside the MCP server processes, the forwarder, Kafka or Wazuh.
- Any new model call, prompt change or agent behaviour.
- Editing or exploring the graph (no dragging, no cross-investigation graph).
- Kubernetes and deployment (milestone 7).

## Anti-goals (it fails if this happens, even if the features work)

- Tracing changes an investigation: a slow, broken or missing viewer delays or fails it.
- Log text or prompts leave the machine without someone having turned that on.
- The graph shows a connection that no piece of evidence contains.
- Scripted (simulated) results are presented as a measure of quality.
- `make up` starts needing the viewer, more memory or an account.

## Constraints

- Docker has about 8 GB, shared with other projects' containers.
- Real model runs cost money and need the owner's yes each time. None has ever been made here.
- Ports stay bound to 127.0.0.1. No new runtime dependency in the dashboard **(my call)**.
- Existing stack and patterns: Python 3.12, FastAPI, LangGraph, React/Vite, Compose profiles,
  test-first.

## What was tested

Arize Phoenix from PyPI (not the container, Docker was not running), with 50 synthetic
investigation-sized traces over OTLP/HTTP using OpenInference attribute names:

- All 50 arrived; spans were recognised as model, tool and agent steps; token counts added up
  correctly (700,000).
- Memory as a macOS process: between about 200 and 450 MB.
- Listens on 6006 (UI and OTLP/HTTP) and 4317 (gRPC). 31 MB of disk after the test.

Not tested: the container image and its memory use inside Docker; Langfuse (no account). From
Langfuse's documentation only: it accepts OTLP over HTTP (not gRPC) at `/api/public/otel`, with
authentication headers.

## Approaches

| Where traces go | Trade-off | |
|---|---|---|
| Local Phoenix, optional single container; Langfuse Cloud by settings | Free, offline, one container; the local viewer is not the one named in the original spec | picked by you |
| Self-hosted Langfuse | Matches the spec; needs about 16 GB, does not fit | rejected |
| Langfuse Cloud only | Nothing to run; needs an account and sends data out to see anything | rejected |

| How the graph is drawn | Trade-off | |
|---|---|---|
| Own SVG, fixed three columns | No dependency, same picture every time, testable; no free layout | picked with the milestone outline |
| Graph library (React Flow, Cytoscape) | Interaction for free; large dependency for at most a few dozen nodes | rejected |

Phoenix is source-available (Elastic License 2.0), not open source. Running it locally is fine.

## Design

### Attack graph

Built from the investigation's existing report and actions, with no new model call. Where it is built
(API or dashboard) is the builder's choice.

- **Nodes:** source addresses, user accounts, hosts. Three columns, left to right, in that order.
- **Edges:** an edge exists only when one piece of evidence (the alert or a log event) names both
  ends. Address–account and account–host; address–host only when the event names no account. Each
  edge lists its evidence and can be followed to it in the report.
- **Marking:** an edge is "suspicious" when one of its events is in `suspicious_event_ids`, or is cited
  by a finding in a report whose verdict is `malicious` or `suspicious` (findings also cite events to
  show they are harmless) **(my call)**; a node when it has a suspicious edge. A node also shows what
  is already known about it: named in the alert, bad reputation (a score of 50 or more from any
  provider), critical asset (criticality 3 or 4; no asset record, no mark) **(my call)**, and any
  response action with its state
  (proposed, approved, done, verified). Meaning is never carried by colour alone.
- **Size:** beyond 30 nodes, keep suspicious ones and those from the alert first and say how many are
  hidden **(my call)**.
- **Access:** the same connections are listed as text under the drawing, which is what screen readers
  and narrow phones get.
- An investigation with fewer than two connected things shows one sentence instead of a drawing.
- While an investigation waits for approval, action states update as they do elsewhere on the page.

### Overview page

A new page at `#/overview`, linked from a small navigation shared by all pages; the list stays the
home page **(my call)**. A range selector: 24 hours, 7 days, 30 days, all (by when the investigation
was created).

It shows: investigations by verdict and by assessed risk severity (with "not assessed"); how many are waiting for approval (linked),
failed or finished with errors; the median time until the report was ready; per agent, model
requests, errors, and the median over investigations of that agent's total model time; tokens and estimated cost by model. It says how many of the investigations are
simulated. A model with no known price shows "unknown", not zero. An empty range says so.

Evaluation and benchmark runs share the database but are left out of every overview figure (they are
stored as not resumable), so the waiting count matches the approvals page **(my call)**.

One read-only, authenticated endpoint supplies it from the existing tables. The price list moves from
the evaluation code to somewhere both can use.

### Traces

**Shape.** One trace per stretch of work on an investigation: a root span, a span per graph step,
and under it a span per model request and per tool call. An investigation that pauses for approval
produces a second trace when it resumes (perhaps in a new process); both carry the investigation ID as
`session.id`, so the viewer groups them. Attributes follow OpenInference names: span kind, model,
token counts, stop reason, tool name, errors. Also: alert source, verdict, and whether it was
simulated.

Simulated runs produce the same shape, with model `simulated`, so traces can be seen and tested
without paying.

**Content.** By default spans carry no prompts, evidence, tool arguments, tool results or answers,
only names, counts, times and the type of any error. Error messages can quote usernames and tool
output, so they count as content, including ones the tracing library would record by itself. `TRACE_CONTENT=true` adds them, passed through the existing
redaction and cut to a fixed length. Redaction removes secrets, not personal data: with content on,
usernames and addresses from the logs are in the traces. Credentials and tokens are never attributes.

**Settings.** `TRACE_ENDPOINT` (full OTLP/HTTP traces URL; empty means tracing off and no behaviour
change), `TRACE_HEADERS` (secret; for Langfuse's authentication), `TRACE_CONTENT` (default false).

**Running it.** `make up-traces` starts a Compose profile `traces` with `arizephoenix/phoenix:23.3.0`
(UI on 127.0.0.1:6006, its own usage reporting turned off, its own volume, a memory limit), points the
API at it and turns content on, because it stays on the machine **(my call)**. It overrides any
endpoint in `.env`, so content meant for the local viewer cannot go elsewhere. Plain `make up` is
unchanged. For Langfuse Cloud, the README gives the two settings; content stays off unless the user
turns it on there.

**Failure.** Spans are sent in the background and dropped if the viewer is unreachable, with a warning
in the log. Nothing waits on the viewer, including shutdown beyond a few seconds.

**First step of the build:** run the container, confirm it takes real traces from the app and measure
its memory in Docker with the rest of the stack. If it needs more than 1 GB, stop and report.

### Benchmarks

`make benchmark` extends the existing evaluation rather than replacing it.

- **Attack** scenarios are those whose expected verdicts are only `malicious`/`suspicious`;
  **harmless** ones are those allowing `benign`. A **missed attack** is an attack judged `benign` or
  `inconclusive`. A **false alarm** is a harmless one judged `malicious` or `suspicious`. A **failed
  run** has no report, or its log analysis or correlation step errored (the report then says
  `inconclusive`, which is not a judgement). Failed runs are counted separately and left out of both
  totals.
- Reported per model: missed attacks, false alarms and failed runs as counts out of their totals,
  full pass rate (the existing checks), median time, median and total cost, and scenarios whose
  verdict differed between runs.
- **Three more harmless scenarios (my call):** today there are two against five attacks, too few to
  say anything about false alarms. Proposed: an administrator's scripted maintenance, a user mistyping
  a password then getting in, and an authorised vulnerability scan. Each needs scripted answers so the
  free run still passes.
- **Comparison:** `--model` sets every agent's model for a run; given twice, both are run and shown
  side by side. The intended comparison is `claude-opus-5-6` and `claude-sonnet-5-6`.
- **Cost guard:** before a real run it says how many investigations on which models it is about to
  run and waits for confirmation (`--yes` skips it). The free run stays `--fake`.
- **Output:** a JSON file and a readable table in `evaluation/results/` (not committed). `--publish`
  also writes `docs/benchmarks.md` with date, models, run count and the number of scenarios; it
  refuses for simulated runs. Until a real run exists, that file is not created.

The sample is small: results are counts, never percentages alone, and the page says so.

Real numbers need the owner's API key. Building this milestone does not spend money; running
`make eval-one` first is recommended, since no real model has yet run through this pipeline and a
comparison is pointless until one investigation works.

## Testing

Test-first. Spans checked with an in-memory exporter (shape, parents, attributes, content off by
default and on when asked, redaction, unreachable endpoint changes nothing). Graph rules and overview
figures tested against seeded data. Benchmark measures tested against made-up result rows. Dashboard
components tested as elsewhere. A walkthrough in a real browser at desktop and phone width, and one
against the real Phoenix container.

**Done when:** an attack scenario shows a graph whose every edge leads to evidence; the overview
matches the database; its trace in Phoenix shows each agent with its model and tool calls; with the
viewer stopped, investigations behave as before; `make benchmark` with `--fake` produces the report
with all scenarios; all existing tests pass. Docs and roadmap updated.

## Left to the builder

Module layout, how spans are added around model requests, graph steps and tool calls, endpoint and
component names, visual design within the existing dashboard style, the length limit on traced
content, the memory limit, and the JSON format of results.
