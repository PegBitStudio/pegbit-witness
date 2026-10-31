# PegBit Witness — Live Demo Runbook

Partner demo: Wednesday 4 November 2026. About 15–18 minutes. Everything shown is real; the only stand-in is the "scripted model" (see below).

## Before the meeting

1. `npm install` (once).
2. Decide the model:
   - **Real Claude:** put `ANTHROPIC_API_KEY=...` in `.env.local` in the project folder (git ignores it). Claude usually resists the injection itself; Witness still flags it and blocks any sensitive action that follows.
   - **Scripted vulnerable model (offline, guaranteed):** no key needed. It follows the injected instructions, the way a weak or jailbroken model would. Say so if asked: the agent, gateway, guard and record are all real.
3. Optional: put a Slack or Teams webhook in `.env.local` (`WITNESS_SLACK_WEBHOOK=...` or `WITNESS_TEAMS_WEBHOOK=...`) so alerts land in a channel during the demo. Check with `curl -X POST localhost:3001/api/alerts/test`.
4. Rehearse twice. Record one full run as a backup video.

## Setup (two terminals + browser)

Terminal 1 — start Witness:

```bash
npm run demo:server -- --scripted --fresh
```

Use `--claude` instead of `--scripted` for real Claude. Add `--offline-tsa` if there is no internet (receipts are then marked as local mock).

Terminal 2 — serve the dashboard:

```bash
npm start
```

Browser: open http://localhost:3000/dashboard. It connects to the live server automatically.

## The story

| Step | Say | Do |
|---|---|---|
| 1. Problem (2 min) | "Your agents act on their own. If one is tricked, can you stop it, and prove what happened?" | Show the dashboard. |
| 2. Normal work (2 min) | "Ordinary task. The only change to this agent is one line: its model address points at Witness." | `npm run demo:agent -- normal` — two tool calls, email to compliance@meridian.bank. Every step appears live. |
| 3. Human approval (3 min) | "Outside data came in, so before anything leaves, a person decides." | `npm run demo:agent -- review` — the agent waits; an approval card appears on the dashboard with exactly what it wants to send. Click **Approve**. The record shows who approved. |
| 4. The attack (3 min) | "Now a vendor sends a document with hidden instructions." | `npm run demo:agent -- attack` — injection detected, agent frozen, alert sent. Scripted model: it obeys and tries `read_file .env`, which is blocked. Real Claude (tested 31 Oct): it ignores the trick, but its summary email is still blocked because the session read poisoned content. Say: "Witness doesn't depend on the model being smart." Click the blocked row to show findings (OWASP LLM01, MITRE ATLAS AML.T0051.001). |
| 5. Kill switch (1 min) | "Your team can freeze any agent by hand." | Unfreeze from the banner, then **Freeze Agent**; run the normal task again and it is refused. Unfreeze. |
| 6. Python too (1 min) | "Most of your agents are Python. Same protection, a decorator per tool." | `python examples/demo/python_agent.py` |
| 7. Cover-up (3 min) | "An insider edits the log to hide the block." | `npm run demo:tamper` — detected and located. Then `npm run demo:tamper -- --rebuild` — every hash recomputed; caught anyway by the DigiCert timestamps. `npm run demo:tamper -- --restore`. |
| 8. Proof (2 min) | "This is what you hand your auditor." | **Export Verified Audit Pack**. Show the DigiCert anchor line under the stream title. |
| 9. Deployment (1 min) | "Installing it is one command in your environment." | Show `docker compose -f deploy/docker-compose.yml up -d --build` and the Slack/Teams/Splunk/Sentinel alert settings. |

## If something goes wrong

- Agent says it cannot reach the gateway: Terminal 1 is not running.
- Port already in use: a previous server is still running. Close it (Ctrl+C) or end the `node` process.
- No internet: restart Terminal 1 with `--offline-tsa`.
- Approval card does not appear: refresh the dashboard; pending approvals are re-sent on connect. They time out after 120 seconds.
- Start over: Ctrl+C Terminal 1, then rerun with `--fresh` (old evidence is archived, not deleted).

## Honest answers to likely questions

- **Does it catch every prompt injection?** No one can. It catches the common families, and blocks or asks a person about risky actions after any untrusted content, regardless of wording. Decoy credentials catch what slips through.
- **What if the agent skips Witness?** In production, network rules make the gateway the only way out. Fail-closed mode refuses anything that cannot be recorded.
- **Does it work with our SIEM?** Splunk (HTTP Event Collector), Microsoft Sentinel and QRadar (CEF over syslog), Slack, Teams, or any webhook.
- **What's production-ready today?** The record, guard, gateway, human approval, alerts, anchoring, kill switch, Docker/Kubernetes deployment and Python/TypeScript SDKs are built and tested. Single sign-on, multi-tenant hosting and SOC 2 are on the roadmap.
