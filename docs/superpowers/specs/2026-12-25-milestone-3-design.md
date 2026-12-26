# CyberShield AI milestone 3: hunting, ATT&CK mapping, real reputation sources

Status: **approved**. Date: 2026-12-25. Builds on the [milestone 2 design](2026-12-25-milestone-2-design.md) and the current code.

## Intent

An investigation today stops at what the alert points to. This milestone lets it find other accounts and machines touched by the same attack, name the attack techniques in the standard MITRE ATT&CK terms, and optionally ask real reputation services about public indicators. It remains a portfolio project on synthetic data.

## Goals

- Answer "who else was hit?" from the stored logs.
- Label correlation findings with ATT&CK techniques that code has checked.
- VirusTotal, AbuseIPDB and OTX, each off until its key is set.
- Nothing internal is sent to an outside service.
- Everything still works and is tested with no key at all.

## Non-goals

Scheduled or analyst-started hunts, hunting more than one step out, reputation lookups for what hunting finds, caching reputation results, the full ATT&CK catalogue, an attack graph, new log sources.

## Anti-goals

- An innocent account offered for action only because it shares an address with an attacker.
- A technique label with no log event behind it.
- An internal name, private address or log line reaching a reputation service.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| A. Code runs fixed searches, Claude judges the hits | Predictable, testable, at most one extra call; finds only what the searches reach | **Chosen** |
| B. A hunting agent decides what to search | Follows unplanned leads; costlier, harder to test, planted log text can steer it | Rejected |
| C. Rules only, matches count | Free and repeatable; flags innocent users on shared addresses | Rejected |

## Workflow

```text
triage -> log analysis + threat intelligence -> hunting -> correlation (+ techniques)
    -> rules -> risk -> response planning -> approval -> execute -> verify
```

## Hunting

**Searches (code).** Starting points are the source addresses, users and hosts named by log analysis's `suspicious_event_ids`, at most 10, addresses first. Alert fields alone start nothing, so an investigation with no suspicious event does not hunt. Each starting point is one `search_events` call over a 7-day window beginning 3 days before the earliest suspicious event, limit 100. When the limit cuts, events from that earliest suspicious time onward are kept first and earlier ones fill what is left, so ordinary traffic before the attack cannot crowd it out. The log server gains an option for this (my call). There is one round: what a search turns up is not searched again.

**What gets judged.** Returned events that name a user or host not already named by a suspicious event, at most 100, chosen in the same order. If there are none, no model call is made. A search that hits its limit, or a dropped starting point or event, is listed as an uncertainty.

**Judgment (one Claude call, no tools, effort `medium`).** It gets the alert, the suspicious events, and the new events with the starting point that found each, all as untrusted data. It returns the usual `AgentOutput` fields and `suspicious_event_ids`. The prompt says a shared address, host or time is not enough by itself. Code drops any ID it did not offer.

**Results.** Marked events become evidence; unmarked ones are not kept, only counted. Marked events join log analysis's everywhere those are used: correlation's input, the assets scored for risk, the response candidates and the planner. So another account found this way is offered the same actions, under the same approval.

The risk formula is unchanged: it takes the most critical and most privileged affected asset, so a hunted account or host raises the score only if it ranks above the ones already found.

**Failure.** A failed search or call is an `AgentError`; the investigation carries on and ends `completed_partial`.

## ATT&CK mapping

- A list of about 30 Enterprise techniques relevant to account, endpoint and data-theft alerts is kept in the repository: ID, name, tactic, one line each, with the ATT&CK version it was taken from and MITRE's attribution notice. The IDs and names are checked against attack.mitre.org when the file is written.
- Correlation gets the list, and each of its findings may carry `technique_ids`. No extra call.
- Code removes IDs not on the list, and all IDs from a finding that cites no existing log event. Removals are noted like other downgrades.
- The report shows each technique with its ID, name and tactic on the finding, and one summary line per tactic. They do not change the verdict or the score.

## Real reputation sources

| Source | Asked about | Score (0 to 100) and labels |
|---|---|---|
| AbuseIPDB | public IP | its confidence score; report count |
| VirusTotal | public IP, domain, file hash | share of engines calling it malicious or suspicious; "12 of 90 engines" |
| OTX | public IP, domain, file hash | 10 per pulse, capped at 100; pulse count |

- Keys: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`. Empty means off. Only the threat-intelligence server process receives them.
- Each source's answer is its own evidence item, naming the source. They are not merged; the model sees each.
- The mock keeps answering from the demo data. With no key set it behaves exactly as today. With a key set, an indicator that is not in the demo data gets only the real answers.
- An error, timeout or rate limit becomes an uncertainty naming the source. No retry, no waiting. "Not found" is `no-data`, which means unknown, not safe.
- The dashboard shows which source said what, and the report says when real sources were on.

**What may leave the machine.** The threat-intelligence tools are called only by code, never chosen by a model. The server enforces the address rule and the two domain name rules (suffix and `INTERNAL_DOMAINS`); the code that extracts indicators enforces where a domain or hash was written, because only it can see that (my call).

- IP addresses that are globally routable (the existing `is_shareable`).
- A file hash only if it was written in a field named `md5`, `sha1`, `sha256` or `file_hash`. Session IDs, API keys and commit IDs have the same shape as hashes, so one found in free text is checked against the mock only (my call).
- A domain only if all hold: it was written in the alert as part of a URL or email address, or in a `domain` or `url` field; it does not end in an internal suffix (`.local`, `.internal`, `.lan`, `.corp`, `.home.arpa`, `.test`, `.example`, `.invalid`, `.localhost`); and it is not under a domain listed in `INTERNAL_DOMAINS` (comma-separated, set by the owner). Only the host name is sent, never a path, query or address.

This is deliberately strict: today `john.smith` or `svc.backup` count as domains. A domain or hash that fails its test is still checked against the mock.

Terms: the free tiers are for non-commercial use (VirusTotal: 4 lookups a minute, 500 a day; AbuseIPDB: 1,000 a day; OTX: no confirmed limit). The README says so, and the owner accepts each service's terms when creating the key. AbuseIPDB's and OTX's current terms were not fully confirmed and should be read at sign-up.

## Demo and evaluation

Two new scenarios, each using addresses, accounts, hosts and dates no other scenario uses, because hunting searches the whole log store:

- **`spreading_attack`:** an attacker's address takes over one account, then signs in to a second and reaches another server. A service account also active on the first server is innocent. Expected: the second account and server are affected and offered actions; the service account is offered none; at least technique T1078 (Valid Accounts).
- **`test_file`:** an antivirus alert for the harmless EICAR test file, with its hash in a `sha256` field, which real services recognise. Expected: `benign` or `inconclusive`, no actions. It is the one demo case where a real key visibly does something.

Both attack scenarios that exist today also expect T1078.

## Data, API, dashboard

- The report gains a hunting section (starting points, events looked at, accounts and hosts found and why) and technique labels. All new fields are optional, so stored reports still open.
- No new endpoint or table is expected.
- Investigations paused for approval before the upgrade still resume.
- Dashboard: an "Also affected" block in the report, technique labels on findings, the source of each reputation result, and the two new scenarios in the list.

## Testing

Direct tests for the starting points, the window and limits, ID filtering, technique filtering and every rule about what may be sent. Real sources are tested against recorded-shape fake HTTP responses; no test and no default run calls them. Their request and response formats are taken from each service's current API documentation during the build. A live check needs the owner's keys and is a separate, optional step.

## Build order

Hunting, then ATT&CK mapping, then real sources. Each works without the ones after it.

## Threat model additions

- Outbound requests are new: a service learns which public indicators are being investigated.
- A planted log line could make hunting mark an innocent account. The analyst sees the evidence and facts before approving, as for any action.
- Reputation responses are untrusted input and are treated as data like logs.

## Risks

- No agent has run on a real model. Hunting depends on log analysis marking the right events first.
- A shared address (VPN, office) can return many events; the 100-event cap may cut off real ones, and the report says so.

## Left to the builder

Module layout, the exact technique list, how the server calls each service, dashboard styling, the wording of notes.
