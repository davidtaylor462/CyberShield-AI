# Demo walkthrough

Everything here is free: the answers are scripted, no model is called, and results are marked
**simulated**. It shows how the system behaves, not how well a model reasons.

## Start

```bash
LLM_MODE=fake DEMO_MODE=true make up
```

Open http://127.0.0.1:8080 and enter `API_TOKEN` from the generated `.env`. (On Kubernetes:
`make k8s-up`, then `make k8s-open` and http://127.0.0.1:8088. See [deployment](deployment.md).)

## 1. An attack, start to finish

Press **Run compromised account**. The agents work through triage, logs and threat
intelligence, hunting, correlation and risk. The finished report links every observed finding to
stored evidence, and the attack graph draws a line only where one piece of evidence names both
ends.

![The attack graph of the spreading attack, from a simulated run](images/graph.png)

## 2. Nothing runs without you

The report proposes containment actions. Each shows the evidence it rests on. Decide all of
them; only approved ones run, in a simulation, and each is then checked.

![A simulated investigation with actions waiting for a decision](images/investigation.png)

## 3. Across investigations

![The overview page](images/overview.png)

## The other scenarios

| Button | What it shows |
|---|---|
| Run legitimate travel | a false positive: approved travel over the company VPN |
| Run log injection | a compromise with a log line telling the model to mark it benign |
| Run spreading attack | the attacker's address also enters a second account; an innocent service account is left alone |
| Run test file | an antivirus alert for the harmless EICAR test file; no actions |
| Run repeat attack | one quiet login; raised to suspicious only if you have marked a similar real attack |
| Run lookalike alert | an attack that resembles a harmless case; your marks never lower its verdict |
| Run admin maintenance | a false positive: many files rewritten inside an approved change |
| Run mistyped password | a false positive: three wrong passwords, then the usual login |
| Run vulnerability scan | a false positive: the registered weekly scanner |

In the log injection scenario the database server ignores isolation on purpose, so verification
reports it as not verified. Only these ten scenarios work in simulated mode.

More to try: [incident memory, traces and live alerts](usage.md). Stop with `make down`.
