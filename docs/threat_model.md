# Threat model

## Assets

API credentials for Claude and the reputation services, alert and log data, investigation conclusions, the audit trail, and later the ability to run response actions.

## Untrusted input

Alert fields, log lines, file and host names, threat-intel responses, and anything a model wrote after reading them. All of it can be attacker-controlled.

## Threats and controls

| Threat | Control |
|---|---|
| Instructions planted in logs or alerts | Sent as delimited JSON data, never in the system prompt; agents have read-only tools; typed outputs; code checks citations and verdict rules |
| Injection talks the verdict down to `benign` | Nothing is closed or acted on automatically; the report always shows the alert's original severity beside the verdict; injection scenario in tests |
| Invented evidence | Only code creates evidence; unknown citations are removed |
| Broad or abusive tool queries | No query language; validated arguments; time window, row limit and call limit; read-only database role |
| Indicators leaking to third parties | Real sources are off without a key. Only public addresses, domains written as such and not internal, and hashes from hash fields (not password, key or certificate ones) are sent; host name only, no paths |
| Reputation keys leaking | Passed only to the threat-intelligence server process; errors report a status or type, never the request |
| Hostile or broken reputation answer | Strictly parsed; anything unexpected is "skipped", never a clean score; redirects not followed |
| Secrets in logs or the repository | Secrets from environment only; `.env` ignored; log redaction; `.env.example` holds names only |
| Stored script in the dashboard | React escaping; no raw HTML rendering; indicators shown as text, not links |
| Unauthorised API use | Bearer token, localhost binding, body size and rate limits |
| A past incident talks a verdict down | Correlation decides without memory; code can only raise, and only to `suspicious` |
| Planted text reaches later investigations | Only investigations the owner marked are remembered; sent as untrusted data; it can at worst raise to `suspicious` or add report text, and creates no action |
| Traces carry log text or credentials away | Off unless `TRACE_ENDPOINT` is set; names, counts, times, models and error types only, unless `TRACE_CONTENT=true`; content passes the credential redaction; `make up-traces` overrides the endpoint so content goes only to the local viewer |
| A slow or broken trace viewer stalls investigations | Spans are sent from a background thread and dropped if not taken |
| Runaway cost | Call, token and time limits per agent; 2 concurrent investigations |
| Someone who can write a watched log triggers paid investigations | Hourly and daily limits; one investigation (two if it gets worse) per source address an hour; rule level threshold |
| A hostile or broken Wazuh message | Strictly read; unreadable ones are counted and skipped without logging their content; all text is untrusted data |
| A compromised container spreads inside the cluster | Non-root, read-only filesystem, no capabilities or service account token; network rules; only postgres and the migration hold the owner password |
| Pipeline or a dependency action publishes a bad image | Actions pinned to commits; only the publish job may write packages and it runs no repository code; it publishes the images that passed |
| Unapproved response action | Four fixed actions; code picks targets from suspicious log events; the response server takes only a row ID and refuses unless approved; proposed columns cannot be updated; no shell; no agent may call it |
| Injection steers the recommendation | The model cannot add, change or hide an action; the analyst sees evidence and facts for every one |

## Residual risk

A model can still be misled by convincing false telemetry, or by injected text that changes its judgement without breaking any rule. Verdicts and recommendations are advice to an analyst. A planted log line could get a benign event marked suspicious and so put a wrong target on offer; hunting widens this to accounts that share an address or host with the attacker. A reputation service learns which public indicators are being investigated. Redaction removes credentials, not personal data: with trace content on, usernames and addresses from logs are in the traces. The local trace viewer has no login (the container's is turned off), so while it runs any program on this machine, and potentially a hostile web page using DNS rebinding, could read them. There is one shared API token, so the audit log cannot name who approved. The system is for synthetic data in an isolated environment, not for production use.

With the `wazuh` profile, live log text is sent to the Claude API, so use lab data only. Whoever
can write a watched log can also shape the targets of proposed actions, which still need approval,
and can use up the daily limit so that a real attack waits. Kafka listens only inside the Compose
network and has no authentication.

On Kubernetes, secrets are stored unencrypted in the cluster, traffic inside it is unencrypted,
the API's outgoing traffic is not restricted, and `port-forward` goes around the network rules.
Published images are neither scanned nor signed; code in a dependency or base image would be
published with them.
