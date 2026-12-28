# CyberShield AI

Multi-agent investigation and response for security alerts. An alert goes in; Claude agents triage it, read
logs and threat intelligence, hunt for other accounts and machines hit by the same attack, and
connect the evidence, labelled with MITRE ATT&CK techniques; code checks their citations, applies
verdict rules and scores the risk. The result is a report in which every observed finding
points at stored evidence. For an attack it then proposes containment actions, runs only the
ones an analyst approves, in a simulation, and checks that they took effect.

**State:** milestone 5. The pipeline and dashboard work and are tested with scripted answers.
The agents have **not yet been evaluated against a real model**, so nothing here says how well
they reason. See the [roadmap](docs/roadmap.md).

```text
alert -> triage -> log analysis + threat intelligence (parallel) -> hunting -> correlation
      -> citation and verdict rules -> risk score -> response planning -> report
      -> your approval -> simulated execution -> verification
```

## Requirements

Docker, [uv](https://docs.astral.sh/uv/), and Node 24 (only for dashboard development).

## Try it without a Claude credential

```bash
LLM_MODE=fake DEMO_MODE=true make up
```

Open http://127.0.0.1:8080 and enter `API_TOKEN` from the generated `.env`. Run a scenario:

| Button | What it shows |
|---|---|
| Run compromised account | unfamiliar login, bulk file reads, outbound transfer |
| Run legitimate travel | a false positive: approved travel over the company VPN |
| Run log injection | a compromise with a log line telling the model to mark it benign |
| Run spreading attack | the attacker's address also enters a second account; an innocent service account is left alone |
| Run test file | an antivirus alert for the harmless EICAR test file; no actions |
| Run repeat attack | one quiet login; raised to suspicious only if you have marked a similar real attack |
| Run lookalike alert | an attack that resembles a harmless case; your marks never lower its verdict |

For the attacks, decide each proposed action on the investigation page. Nothing runs until
all are decided. In the log injection scenario the database server ignores isolation on purpose,
so verification reports it as not verified.

Results are marked **simulated**: the answers are scripted and no model is called. Only the
seven demo scenarios work in this mode.

`make down` stops the stack.

## Run with real agents

This calls the Claude API and costs money. The default model is `claude-opus-5-6`, which needs
30-day data retention on the organisation. Override per agent with `AGENT_MODEL_<AGENT>`
(`TRIAGE`, `LOG_ANALYSIS`, `THREAT_INTELLIGENCE`, `HUNTING`, `CORRELATION`, `RISK`, `RESPONSE_PLANNING`, `MEMORY`) when running on the host.

Either put a key in `.env` as `ANTHROPIC_API_KEY=...` and run `make up`, or sign in once and run
the API on the host, which picks the sign-in up (the container cannot):

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
docker compose up -d postgres
make dev-api          # http://127.0.0.1:8000
make dev-dashboard    # in another terminal: http://localhost:5173
```

## Evaluate

With a key in `.env`, start with `make eval-one` and read the time and cost in its row before
running all twenty-one. Each agent has a 120 s limit.

```bash
make eval-fake   # checks the pipeline, free
make eval-one    # one investigation with the real model, costs money
make eval        # three runs per scenario (twenty-one investigations), costs money
```

Each writes a table of verdict, severity, pass or fail, time, tokens and cost to
`evaluation/results/`.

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

## Develop

```bash
make env && docker compose up -d postgres   # make env also adds variables an older .env lacks
uv sync && (cd apps/dashboard && npm ci)
make test lint
```

Tests use their own database and never call the Claude API.

## Limits

Built for synthetic data on one machine, not for production. A model can still be misled by
convincing false telemetry or by injected text that breaks no rule, so verdicts are advice to
an analyst. Actions change only a simulated environment, and "verified" means that state
changed, not that an attacker was stopped. One shared token means the log cannot say who
approved. Details: [threat model](docs/threat_model.md),
[architecture](docs/architecture.md), [agent design](docs/agent_design.md), [API](docs/api.md).

Technique names are from MITRE ATT&CK 20.2. © 2026 The MITRE Corporation. This work is reproduced
and distributed with the permission of The MITRE Corporation.
