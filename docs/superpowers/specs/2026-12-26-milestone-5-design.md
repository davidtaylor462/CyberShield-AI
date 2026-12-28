# CyberShield AI milestone 5: live alerts from Wazuh

Status: **approved** 2026-12-26. Date: 2026-12-26.
Builds on [milestones 1 to 4](2026-12-24-cybershield-ai-design.md).

## Intent

Until now alerts and log events come from demo scenarios. After this milestone a Wazuh manager raises
alerts from a log file it watches, they travel through Kafka, and CyberShield stores them as evidence
and investigates the serious ones without anyone submitting them.

## Goals

- A Wazuh alert becomes an investigation with no manual step, and its evidence includes the other
  Wazuh alerts about the same account, address or host.
- One attack that raises many alerts costs one investigation (at most two, see Grouping).
- Paid model use from live alerts has a hard hourly and daily limit.
- No alert is lost silently: it is delivered, or waiting, or counted and logged as dropped.
- Everything new is in an optional Compose profile. Without it the system behaves as today.
- The whole path can be tried without an Anthropic key.

## Non-goals

- Redis (nothing needs it), the Wazuh indexer and dashboard.
- Wazuh agents on other machines: the manager watches a file in its own container.
- Windows and cloud field mappings; Linux syslog-style alerts only.
- Raw logs. CyberShield receives only what a Wazuh rule matched.
- An HTTP endpoint for submitting events.
- Real production data: log text is sent to the Claude API. Lab data only.
- Wazuh 5.0.

## Anti-goals

- A noisy source that runs up a bill.
- Alerts that vanish because of a limit, a restart or a bad message.
- Any new way for incoming data to cause a response action without approval.

## What was tested before writing this

A throwaway `wazuh/wazuh-manager:4.14.12` container on this Mac (arm64), removed afterwards:

- It runs without the indexer. With the indexer and vulnerability detection switched off it used
  about 400 MB at rest. The image is 2.9 GB on disk.
- Eleven SSH login lines (ten failures, one success) produced **12 alerts** at levels 5, 10 and 12.
- Alerts are written one JSON object per line to `/var/ossec/logs/alerts/alerts.json`, owned by
  `999:999`, mode `640`, and also hard-linked into a dated folder.
- Fields seen: `id`, `timestamp`, `rule.{id,level,description,groups,mitre,firedtimes}`,
  `data.{srcip,srcport,dstuser}`, `predecoder.hostname`, `agent.name`, `full_log`.
- The image's Python has no Kafka client.

Not tested: Kafka on this machine, the daily file rotation, Wazuh 5.0.

## Approaches

How the milestone is scoped (chosen by the owner):

| Approach | Trade-off | Decision |
|---|---|---|
| A. Queue in PostgreSQL only | Smallest; no Kafka | Rejected |
| B. Kafka, Wazuh manager only, event intake | Holds bursts and survives restarts; more to run | **Chosen** |
| C. B plus Redis and the Wazuh dashboard | Matches the original brief; does not fit in 8 GB; no job for Redis | Rejected |

How alerts get from Wazuh to Kafka (the builder's side of B, changed after the test):

| Approach | Trade-off | Decision |
|---|---|---|
| Wazuh runs a custom script per alert that publishes to Kafka | Needs a Kafka client added to the Wazuh image; alerts are lost if Kafka is down when it runs | Rejected |
| A small forwarder of ours reads `alerts.json` | No change to the Wazuh image; keeps its place, so an outage only delays; must handle file rotation | **Chosen** |

## The path

```mermaid
flowchart LR
    L[watched log file] --> W[Wazuh manager] --> F[alerts.json] --> FW[forwarder] --> K[Kafka<br/>wazuh.alerts] --> IN[intake, inside api]
    IN --> E[(log_events)]
    IN --> G[(intake groups)]
    G --> S[scheduler: settle, group, limits] --> R[investigation runner]
```

### Compose profile `wazuh`

| Service | What | Memory limit |
|---|---|---|
| `wazuh` | `wazuh/wazuh-manager:4.14.12`, indexer and vulnerability detection off, one watched file | 1 GB |
| `kafka` | `apache/kafka`, pinned version, one node (KRaft), one topic, one partition, 7 days kept, not published to the host | 1 GB, heap 512 MB |
| `forwarder` | our API image running the forwarder; reads the alerts volume as group `999` | 128 MB |

`make up-wazuh` starts the profile and tells the API where Kafka is (`KAFKA_BOOTSTRAP`). Empty means
intake is off. `make up` is unchanged.

### Forwarder

Reads whole lines only, publishes each unchanged, and saves its position (file identity and offset)
only after Kafka confirms. When the file is replaced it finishes the old one first. After being down
across a rotation it looks for the old file in the dated folders; if it is gone, it logs the gap.
Delivery is at least once; repeats are harmless because IDs are stable.

### Intake

Turns one message into records. All text stays untrusted data.

| CyberShield field | From Wazuh |
|---|---|
| event id | `wz-` + `id` |
| time | `timestamp` |
| user | `data.dstuser`; `data.srcuser` if that is missing, or if `dstuser` is `root` and `srcuser` is set; else none |
| source address | `data.srcip` if it is a valid address |
| host | `predecoder.hostname`, else `agent.name` |
| category | from `rule.groups`: authentication ones to `authentication`, `syscheck` to `file_access`, `firewall`, `web` and `ids` to `network`, anything else to `application` |
| message | `full_log`, else `rule.description`, cut to 2000 characters |
| data | rule id, level, groups, MITRE ids |

Every accepted message is stored as a log event. A message of level **10 or higher** also counts as
an alert, with `source` `wazuh`, the rule description as its name and severity from the level (3–6
low, 7–11 medium, 12–14 high, 15 critical). A message that cannot be read is counted, logged without
its content, and skipped. The Kafka offset is committed after the database commit.

### Grouping and limits

- Alerts are grouped by source address, else user, else host. One address trying many accounts is
  then one group, and attacks on a shared name such as `root` from different places stay separate.
  (Builder's call. Limit: an attack on one account from many addresses makes many groups, which only
  the hourly and daily limits bound.)
- The first alert of a group waits **60 seconds**, so follow-on events arrive; the investigation then
  uses the group's highest-level alert.
- For **60 minutes** after that, further alerts of the group only add events. One exception: a level
  higher than the one investigated starts one more investigation.
- At most **6** investigations an hour and **20** a day start from live alerts. Over the limit a group
  waits; after 24 hours it expires and is counted. Submissions by hand and demos are not counted.
- When a place frees up, the highest level goes first, then the oldest. None are held back for
  critical alerts. (Builder's call.)
- All numbers are settings. Groups live in PostgreSQL, so a restart keeps them.

With the default model the worst case is roughly 20 investigations, under $10 a day. That rests on an
unmeasured guess of $0.50 each.

### Related events

The evidence must not depend on the model choosing the right search. When a live investigation
starts, code attaches the Wazuh events from the hour either side of its alert that share its source
address, user or host: at most 50, highest level first, then nearest in time. Log analysis can still
search for more. (Builder's call.)

### What the owner sees

`GET /api/intake`: on or off, connected or not, alerts received, waiting, started in the last hour
and day with their limits, expired and unreadable. The investigation list shows one line from it,
only when intake is on, and says so plainly when alerts are waiting because of a limit. Wazuh
investigations show their source.

### Storage

One migration for the intake groups and counters, granted to the `app` role only. Events from Wazuh
older than 30 days are deleted; evidence already copied into investigations stays.

## Trying it

- `make wazuh-attack` appends the SSH lines used in the test to the watched file, so a real manager
  raises real alerts.
- With `LLM_MODE=fake`, today's scripted client has no answer for unknown accounts. It gains a
  generic one for `wazuh` alerts: it searches the logs around the alert and concludes
  `inconclusive`, saying no judgement was made. It shows the path, not the analysis.
- With a key, `LLM_MODE=real` investigates them for real, within the limits.

## Testing

Tests are written first and need no Wazuh, Kafka or key: mapping (from recorded alert lines), the
forwarder (partial lines, restart, rotation), grouping, escalation and limits with a fake clock, and
intake against PostgreSQL with a stand-in message source. One walkthrough on this machine with the
real profile is the end-to-end check, including stopping Kafka and the API during an attack.

**Done when:** `make up-wazuh` and `make wazuh-attack` produce at most two investigations for the
attack, with the login events as evidence; stopping the API or Kafka for a few minutes loses nothing;
and `make up` behaves as before.

## Left to the builder

Module layout, the Kafka client library, table columns, log wording, dashboard styling.
