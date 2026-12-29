# Using CyberShield AI

These run with [Docker Compose](../README.md#quick-start).

## Incident memory

On any investigation with a report, mark it **Real attack** or **False alarm**, with a note if you
like. Only marked investigations are remembered. A later one that shares a user, host, address,
domain, file hash or ATT&CK technique with them, or is worded alike, lists them under "Similar
past incidents" with what was done and how it turned out.

A resemblance to a real attack can raise `benign` or `inconclusive` to `suspicious`. It never
lowers a verdict, so a new attack that looks like an old false alarm is judged as before. Only
events the agents flagged can get actions, so a raised verdict may offer none.

To try it: run compromised account, mark it **Real attack**, then run repeat attack. Without the
mark, repeat attack is `inconclusive`. Simulated and real runs keep separate memories.

Similar wording is judged by a small model (`BAAI/bge-small-en-v1.5`, about 67 MB) that runs
inside the app; no text leaves your machine for it. The Docker image includes it. Outside Docker
the API downloads it from Hugging Face when it first starts, which can take several minutes.
Until then, investigations carry on and match on shared facts only, and an incident marked in that
time is not matched by wording until you mark it again. All login alerts read much alike to it, so shared facts do most of the work.

## See what happened

- **Attack graph** (on each investigation): source addresses, accounts and hosts. A line is drawn
  only where one piece of evidence names both ends, and each line lists that evidence.
- **Overview** (`#/overview`): verdicts, assessed risk, what is waiting for approval, time to
  report, and each agent's model requests, errors, time and cost. Evaluation runs are left out.
- **Traces**: every graph step, model request and tool call, over OpenTelemetry.

```bash
LLM_MODE=fake DEMO_MODE=true make up-traces   # viewer at http://127.0.0.1:6006
```

`make up-traces` adds [Arize Phoenix](https://github.com/Arize-ai/phoenix) (source-available,
Elastic License 2.0; about 500 MB of memory). It records prompts, log text and tool results,
because they stay on this machine. It has no login, so anything on this machine can read them
while it runs; stop it with `make down` when you are done.

To send traces to Langfuse Cloud instead, set these in `.env` and run `make up` (**not tested**:
it needs an account):

```bash
TRACE_ENDPOINT=https://cloud.langfuse.com/api/public/otel/v1/traces
TRACE_HEADERS=Authorization=...   # as Langfuse's OpenTelemetry guide gives it
```

There, traces hold only names, counts, times, models and error types. `TRACE_CONTENT=true` adds
the text; redaction removes credentials, not usernames or addresses.

## Real reputation sources (optional)

A local mock answers reputation lookups. To also ask VirusTotal, AbuseIPDB or OTX, create a key
with that service (you accept its terms when you do) and put it in `.env`:

```text
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
INTERNAL_DOMAINS=      # your own domains, comma-separated; never sent
```

Then `make up`. Each source is off while its key is empty. Keys work in simulated mode too, so
they can be tried without a Claude credential. The free tiers are for non-commercial use
(VirusTotal: 4 lookups a minute and 500 a day; AbuseIPDB: 1,000 a day; OTX: no confirmed limit).

**Set `INTERNAL_DOMAINS` before adding a key.** While it is empty, the domain in any email
address or URL in an alert is sent, your organisation's own included (`jsmith@acme.com` sends
`acme.com`).

Only public IP addresses, domains written in a URL, email address or `domain`/`url` field, and
file hashes in a field named `md5`, `sha1`, `sha256` or `file_hash` are ever sent. A `domain`
under a user, host or similar field is treated as a directory domain and held back, as is a hash
under a password, token, key, session or certificate field. Most demo
addresses are reserved ones, so the test file scenario is the one where a key visibly does
something.

**The calls have only been tested against fake responses.** Run that scenario with your key to
confirm a source works; an answer in an unexpected shape shows as an uncertainty, never as a
clean result. The OTX pulse count field in particular is unconfirmed.

## Live alerts from Wazuh (optional)

```bash
LLM_MODE=fake make up-wazuh   # adds Wazuh, Kafka and a forwarder
make wazuh-attack             # ten failed SSH logins, then a success
```

About a minute after the attack, investigations marked **wazuh** appear: the Wazuh manager raised
alerts, the forwarder sent them to Kafka, and the API stored every one as evidence and started
investigations for those of level 10 or higher. In simulated mode they end `inconclusive`: the
answers are scripted, so this shows the path, not the analysis.

**With `LLM_MODE=real` this spends money without being asked**, up to 6 investigations an hour and
20 a day (`INTAKE_PER_HOUR`, `INTAKE_PER_DAY`, `INTAKE_TRIGGER_LEVEL`). The cost of one is still
unmeasured. Alerts of one source address share an investigation for an hour; one more starts if
something more serious arrives. Alerts over the limit wait, and are dropped and counted after a day.

The manager watches one file inside its own container. There are no agents on other machines, no
Wazuh dashboard, and only Linux syslog-style fields are mapped. Use lab data only: log text is
sent to the Claude API. The Wazuh image is about 2.9 GB.

Memory in use after an attack, measured on one Mac: Wazuh 356 MB, Kafka 353 MB, API 321 MB,
PostgreSQL 81 MB, forwarder 18 MB, dashboard 10 MB.

`make up` leaves the Wazuh containers as they are; `make down` stops everything.

## Submit your own alert

```bash
set -a && . ./.env && set +a
curl -s http://127.0.0.1:8000/api/alerts -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' -d '{"source":"manual","external_id":"1",
  "rule_name":"unfamiliar_location_login","severity":"medium","user":"someone",
  "occurred_at":"2026-12-20T10:00:00Z","description":"Login from a new location."}'
```
