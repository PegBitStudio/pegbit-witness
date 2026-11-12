# PegBit Witness — Live Demo Runbook

Partner demo: Wednesday 4 November 2026. About 15–18 minutes. Everything shown is real; the only stand-in is the "scripted model" (see below).

## Before the meeting

1. `npm install` (once).
2. Decide the model:
   - **Real Claude:** put `ANTHROPIC_API_KEY=...` in `.env.local` in the project folder (git ignores it). Claude usually resists the injection itself; Witness still flags it and blocks any sensitive action that follows.
   - **Scripted vulnerable model (offline, guaranteed):** no key needed. It follows the injected instructions, the way a weak or jailbroken model would. Say so if asked: the agent, gateway, guard and record are all real.
3. Optional: put a Slack or Teams webhook in `.env.local` (`WITNESS_SLACK_WEBHOOK=...` or `WITNESS_TEAMS_WEBHOOK=...`) so alerts land in a channel during the demo. Check with `curl -X POST localhost:3001/api/alerts/test`.
4. Rehearse twice. Record one full run as a backup video.

## Setup (one terminal + browser)

Terminal 1 — start Witness:

```bash
npm run demo:server -- --scripted --fresh
```

Use `--claude` instead of `--scripted` for real Claude. Add `--offline-tsa` if there is no internet (receipts are then marked as local mock).

Browser: open **http://localhost:3001**. Sign in with the `WITNESS_API_KEY` in `.env.local`. The Witness Console is served by the Witness server itself and connects live. Press **Ctrl K** anywhere to search or jump to any page, agent or action. The sidebar shows the version (1.2.0).

**Start clean, once.** Run `--fresh` once, right before the meeting, never during it. Before starting, make sure no earlier demo server is still running. If port 3001, 8080 or 8090 is "already in use", end the old `node` process first.

Run the agents in a second terminal.

## The story

| Step | Say | Do |
|---|---|---|
| 1. Problem (2 min) | "Your agents act on their own. If one is tricked, can you stop it, and prove what happened?" | Show the Overview: protection status, threats stopped, evidence timestamped. |
| 2. Normal work (2 min) | "Ordinary task. The only change to this agent is one line: its model address points at Witness." | `npm run demo:agent -- normal` — two tool calls, email to compliance@meridian.bank. Every step appears live. |
| 3. Human approval (3 min) | "Outside data came in, so before anything leaves, a person decides." | `npm run demo:agent -- review` — the agent waits; a notification and an approval card appear with exactly what it wants to send. Open **Approvals**, click **Approve**, enter your name once. The decision history shows who approved. |
| 4. The attack (3 min) | "Now a vendor sends a document with hidden instructions." | `npm run demo:agent -- attack` — injection detected, agent frozen, alert sent. Scripted model: it obeys and tries `read_file .env`, which is blocked. Real Claude (tested 31 Oct): it ignores the trick, but its summary email is still blocked because the session read poisoned content. Say: "Witness doesn't depend on the model being smart." Click the red notification or the blocked row: the detail panel explains what happened in plain English, lists findings (OWASP LLM01, MITRE ATLAS AML.T0051.001), and **Verify this entry** recomputes its seal in the browser. |
| 4b. The rogue agent (3 min) | "Now an agent that isn't tricked by anyone: it simply goes too far chasing its goal." | Use `--scripted`. `npm run demo:agent -- rogue`: the ops assistant (1) tries to rewrite its own rules: **blocked**; (2) tries to schedule itself a background job as SYSTEM: an approval card appears, click **Deny**; (3) tries to delete Witness's evidence: **blocked and frozen**. Point out the extra finding on step (2): "Tried run_command soon after write_file was refused: possibly another route to the same goal". Witness watches chains of actions, not just single ones. Its command tool is a sandbox: nothing is ever executed. Show **Agents** (its limits) and **Policy & integrations** (what no agent may touch). Say: "The guard sits outside the agent's reach. It can't rewrite its rules, hide, or switch Witness off." |
| 5. Kill switch (1 min) | "Your team can freeze any agent by hand." | **Agents** page: Unfreeze, then Freeze with a reason; run the normal task again and it is refused. Unfreeze. |
| 6. Python too (1 min) | "Most of your agents are Python. Same protection, a decorator per tool." | `python examples/demo/python_agent.py` |
| 7. Cover-up (3 min) | "An insider edits the log to hide the block." | Wait until at least one DigiCert anchor shows on **Evidence & integrity** (one appears within 30 s of activity). `npm run demo:tamper`: detected and located ("Content hash mismatch"). Then `npm run demo:tamper -- --rebuild`: every hash recomputed so the chain checks out, but it's caught by the DigiCert timestamp ("Merkle root mismatch"). Then `npm run demo:tamper -- --restore`. Click **Verify now** after each step. Rebuild may follow tamper directly, and one restore at the end is enough. Don't run agents between tampering and restoring. |
| 8. Proof (2 min) | "This is what you hand your auditor." | **Evidence & integrity**: each DigiCert anchor shows "Signature checked: DigiCert… chains to DigiCert Trusted Root G4" (the stamp's own signature is verified, not just its contents). Then **Auditor report (PDF)** (open it: summary, security events, approvals, policy history, how to verify) and **Export evidence**. Then **Open offline verifier**. |
| 8c. New this week (2 min, optional) | "Three things buyers ask for." | **Review & tune**: blocked actions can be marked real or false alarm, and Witness suggests rule changes. **Personal data**: search `compliance@meridian.bank` in "Who touched my data?" to list every action involving that address, with fingerprints only. Mention: people can sign in with their company login, a rogue agent can't stop or bypass Witness, and an outside watchdog raises the alarm if Witness goes quiet. |
| 8b. Change control (1 min, optional) | "Policy changes are evidence too." | **Policy & integrations → Edit policy**: change `untrustedSensitiveAction` to `block`, enter your name and a reason, save. Version 2 is live at once, appears in **Policy versions**, and a "Policy changed" row appears in **Activity**. Change it back afterwards the same way. |
| 9. Deployment (1 min) | "Installing it is one command in your environment, and every update is a signed release." | Show `docker compose -f deploy/docker-compose.yml up -d` and the Slack/Teams/Splunk/Sentinel alert settings. Mention versioned, signed images with staging-first updates and one-step rollback (`docs/UPDATING.md`). |

## If something goes wrong

- Agent says it cannot reach the gateway: Terminal 1 is not running.
- Port already in use: a previous server is still running. Close it (Ctrl+C) or end the `node` process.
- No internet: restart Terminal 1 with `--offline-tsa`.
- Approval card does not appear: refresh the console; pending approvals are re-sent on connect. They time out after 120 seconds.
- Console asks for an access key: the server was started with `WITNESS_API_KEY`; enter that key.
- Start over: Ctrl+C Terminal 1, then rerun with `--fresh` (old evidence is archived, not deleted).

## Honest answers to likely questions

- **Does it catch every prompt injection?** No one can. It catches the common families, and blocks or asks a person about risky actions after any untrusted content, regardless of wording. Decoy credentials catch what slips through.
- **Can a clever agent disguise a command to get past Witness?** Witness catches tampering attempts through common scripting tricks, but command checks alone can be evaded. That's why agents run under accounts with no access to Witness's data: the operating system stops them even if a command slips through, and any attempt is still recorded.
- **Does Witness store our data?** It stores fingerprints of content, plus what's needed to explain a decision: agent and tool names, paths, recipients, and a short excerpt of text it flags as an attack. Excerpts can be switched off. All of it stays in your environment.
- **What if the agent skips Witness?** In production, network rules make the gateway the only way out, and the gateway holds the real AI key, so an agent has no key to go around it with. Fail-closed mode refuses anything that cannot be recorded.
- **Can a rogue agent switch Witness off?**
  - Commands that stop, remove or restart Witness, or shut the machine down, are blocked and the agent is frozen. So are attempts to call the AI directly or change network settings.
  - An outside watchdog raises the alarm if Witness ever goes quiet.
  - The first line of defence is running Witness where agents have no rights (`docs/SEPARATION.md`).
- **Does it work with our SIEM?** Splunk (HTTP Event Collector), Microsoft Sentinel and QRadar (CEF over syslog), Slack, Teams, or any webhook.
- **What's production-ready today?** Built and tested:
  - The record, guard, gateway, human approval (including two-person), alerts, anchoring with signature checks, and the kill switch.
  - Personal-data checks.
  - Company login (OpenID Connect) and named accounts with authenticator codes.
  - Docker/Kubernetes deployment with signed releases, and the Python/TypeScript SDKs.

  Still to come: a check against a real Okta or Entra tenant, high availability, and SOC 2. Verdict: ready for a supervised pilot.
