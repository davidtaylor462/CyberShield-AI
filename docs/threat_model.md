# Threat model

## Assets

API credential for Claude (and later threat-intel providers), alert and log data, investigation conclusions, the audit trail, and later the ability to run response actions.

## Untrusted input

Alert fields, log lines, file and host names, threat-intel responses, and anything a model wrote after reading them. All of it can be attacker-controlled.

## Threats and controls

| Threat | Control |
|---|---|
| Instructions planted in logs or alerts | Sent as delimited JSON data, never in the system prompt; agents have read-only tools; typed outputs; code checks citations and verdict rules |
| Injection talks the verdict down to `benign` | Nothing is closed or acted on automatically; the report always shows the alert's original severity beside the verdict; injection scenario in tests |
| Invented evidence | Only code creates evidence; unknown citations are removed |
| Broad or abusive tool queries | No query language; validated arguments; time window, row limit and call limit; read-only database role |
| Indicators leaking to third parties | Private and reserved addresses never sent; milestone 1 provider is local |
| Secrets in logs or the repository | Secrets from environment only; `.env` ignored; log redaction; `.env.example` holds names only |
| Stored script in the dashboard | React escaping; no raw HTML rendering; indicators shown as text, not links |
| Unauthorised API use | Bearer token, localhost binding, body size and rate limits |
| Runaway cost | Call, token and time limits per agent; 2 concurrent investigations |
| Unapproved response action (milestone 2) | Fixed typed playbooks; approval bound to the exact action and arguments; no shell; executor is not an LLM tool |

## Residual risk

A model can still be misled by convincing false telemetry, or by injected text that changes its judgement without breaking any rule. Verdicts are advice to an analyst. The system is for synthetic data in an isolated environment, not for production use.
