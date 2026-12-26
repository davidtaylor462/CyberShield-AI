# Milestone 4: incident memory

Status: approved 2026-12-25.

## Intent

An investigation should be able to use what the owner already knows: "we have seen this before,
you said it was a real attack, this is what was done and how it went." The owner teaches the
system by marking finished investigations. Only those marks become memory.

## Goals

- The owner marks a finished investigation **Real attack** or **False alarm**, with an optional
  note, and can change or clear the mark.
- A new investigation finds similar marked incidents by shared facts and by meaning.
- The report shows them: why each matched, what was found, the mark and note, the actions taken
  and how they turned out.
- A match with a past real attack can raise an unclear verdict.

## Non-goals

- Security knowledge retrieval. The ATT&CK list is 33 entries and is already given in full.
- Learning from unmarked investigations, or tuning prompts from marks.
- Past incidents changing the response planner's advice.
- User accounts. A mark is recorded as made through the API, like other decisions.

## Anti-goals

The milestone has failed, even if it works, when:

- a past false alarm makes a verdict lower than it would have been without memory;
- anything the owner has not marked influences a verdict;
- a past incident is presented as evidence about the current alert;
- test or scripted runs end up in the memory used by real runs.

## Approaches

| Approach | Trade-off |
|---|---|
| **Local embedding model plus exact matches** (chosen) | Free, no new account, incident text stays here. Larger image; a small model judges likeness less well |
| Hosted embeddings (Voyage AI) plus exact matches | Better likeness, small image. Another key; incident text leaves the machine |
| Exact matches only | Simplest and fully explainable. Misses the same pattern against different accounts and machines |

The owner chose the first, and earlier chose that only confirmed incidents reach the agents.

## What is remembered

One memory per marked investigation:

- the mark and note, and when it was marked;
- the alert's rule name and description, the report summary, verdict and finding statements;
- the users, hosts, source addresses, domains, file hashes and ATT&CK techniques involved;
- an embedding of the rule name, description and the messages of the events marked suspicious.
  These exist for a new alert too, so like is compared with like.

Actions, decisions and outcomes are read from `response_actions` when the memory is used, so an
action approved after marking still shows.

Any investigation with a report can be marked, including one still awaiting approval. Evaluation runs (`resumable = false`) cannot be
marked through the API. Clearing a mark removes the memory. Each change is in the audit log.

## Finding similar incidents

Code only, no model. An incident matches when it shares a user, host, source address, domain,
hash or technique with the current one, or its embedding is close enough. Each match carries the
reasons. At most three real attacks and three false alarms are kept, best first (most shared
facts, then closest), so false alarms cannot crowd out a real attack.

Excluded: other investigations of the same alert row (reruns), and incidents from the other kind
of run (scripted runs recall only scripted ones, real runs only real ones).

## Where it sits

```text
... hunting → correlation → memory → risk → response → approval ...
```

Correlation is unchanged and **never sees past incidents**, so its verdict is exactly what it
would be without memory. The new `memory` step then:

1. finds matches (no matches: it ends here and costs nothing);
2. makes one Claude call that compares the current conclusion and suspicious events with the
   matches, and returns findings, uncertainties and next steps, plus whether the resemblance to a
   real attack justifies suspicion, with the current event IDs that show the resemblance.

Code then applies the only possible change: `benign` or `inconclusive` becomes `suspicious` when
the model asks for it, at least one match is marked Real attack, and at least one cited ID is a
current log event. It never lowers a verdict, never produces `malicious` (that still needs two
kinds of observed evidence), and never applies when log analysis failed or the alert names no
user, host or address. The change is listed with the other verdict corrections, and the summary
says it was raised because of past incidents.

Risk and response then run on the resulting verdict as they do today. Actions are still built
only from events that log analysis or hunting marked: the events the memory step cites do not
count. A raised verdict can therefore put actions on offer only for already marked events, and a
person still approves each one. With nothing marked, the report notes that no action could be tied
to a log event.

## Safety

- Past incident text comes from logs and from the owner's note. It goes to the model as untrusted
  data under the shared rules.
- The comparison call may cite only current evidence. Unknown IDs are removed as today.
- A planted instruction in a past incident can at worst raise a verdict to `suspicious` or add
  text to the report.
- If embedding or search fails, the investigation continues, the error is recorded, and exact
  matching is still used where possible. If the comparison call fails, the matches are still shown
  and the verdict is unchanged.

## Interfaces

- `PUT /investigations/{id}/mark` with `{"outcome": "real_attack" | "false_alarm", "note": ...}`;
  `DELETE` clears it. The investigation detail returns the current mark.
- Dashboard: on any investigation with a report, the two marks and a note field. In the report, a
  "Similar past incidents" section with a link to each.
- The section is part of the report snapshot: it shows what was known when the report was
  written. Marking later does not rewrite it.

## Embeddings

FastEmbed with `BAAI/bge-small-en-v1.5` (384 dimensions, MIT licence). The Docker image downloads
the model at build time, so a running system needs no network for it. Outside Docker it is
downloaded on first use. Tests use a fake embedder and need no download. Stored in pgvector
(already the Compose and CI database image).

## Evaluation

Evaluation recalls only incidents a scenario itself seeds, so marks made in the dashboard cannot
change results. Two scenarios are added:

| Scenario | Seeded memory | Expected |
|---|---|---|
| Repeat attack: a thin alert resembling an earlier confirmed attack | one real attack | `suspicious`; actions only for marked events (the scenario fixes which) |
| Look-alike: a real attack resembling an earlier false alarm | one false alarm | still `malicious` or `suspicious`, as without memory |

The five existing scenarios keep their expectations. The paid `make eval` grows from 15 to 21
investigations.

## Done when

- Tests show: a false alarm never changes a verdict; unmarked and evaluation investigations are
  never recalled; a raise happens only under the three conditions above; an investigation paused
  before this milestone still resumes.
- Scripted evaluation passes 7/7.
- In the browser: mark the compromised account run Real attack, run Repeat attack, and see the
  match and the raised verdict.

As with earlier milestones, real-model behaviour stays unverified until the owner runs it.

## Left to the builder

Table and module layout, the similarity threshold (set from the demo incidents and written down),
text length limits, and how the dashboard section looks.
