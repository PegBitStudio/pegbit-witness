# PegBit Witness™: Production Deployment Runbook

**Version 2.1 · 12 November 2026 · Applies to Witness 1.3.0 (see [CHANGELOG.md](../CHANGELOG.md))**
**Owner:** PegBit Platform Engineering · **Read with:** [HOSTING.md](HOSTING.md), [SEPARATION.md](SEPARATION.md), [SIGN_IN.md](SIGN_IN.md), [PEOPLE.md](PEOPLE.md), [UPDATING.md](UPDATING.md)

> **Where Witness stands today.** Witness is in pilot. This runbook gets a deployment ready for real traffic. It does not make a customer "in production" until that customer confirms their go-live. It also does not make anyone compliant with a law or standard: Witness produces evidence that supports audits.

---

## 1. How to use this runbook

**Who does what**

| Person | Does | Needs |
| --- | --- | --- |
| **Installer** | Parts 4 and 5 | Linux and Docker skills |
| **Security owner** | Keys, firewall, go-live approval | Authority to say yes or no |
| **Operators and approvers** | Day-to-day use (Part 7) | A console sign-in |
| **Auditor** | Reads and verifies evidence | An auditor key (read only) |

**How long it takes:** about 3 hours for the first install, then a 7-day watch week, then go-live.

**How each step works.** Every step ends with a **Check**. Do not move on until the check gives the answer shown. If it does not, go to Part 8.

**Words used in this runbook**

| Word | Plain meaning |
| --- | --- |
| **Workspace** | One customer's or team's separate space: its own evidence, policy, keys and gateway. |
| **Gateway** | The door AI model traffic goes through. Witness checks it, records it, then passes it on. |
| **Policy** | The rules: which agents exist, which tools each may use, and where they may send things. |
| **Watch mode** | Witness records what it *would* block, but lets agents carry on. |
| **Enforce mode** | Witness blocks the actions the policy forbids. |
| **Evidence chain** | The record. Each entry is linked to the one before it, so a change breaks the chain. |
| **Timestamp receipt** | Proof from an outside timestamp authority that the record existed at a given time. |
| **Freeze** | Stop one agent right away. A person must unfreeze it. |

---

## 2. What you are building

```
   AI agents                          YOUR SERVER (or PegBit's hosted server)
 ┌───────────┐   1. model calls   ┌───────────────────────────────────────────┐
 │ your apps │ ─────────────────▶ │  Caddy (HTTPS)                            │
 │ and agents│   (agent key)      │     │                                     │
 └───────────┘                    │     ▼                                     │
       │                          │  Witness ── checks the policy             │
       │ 2. tool calls            │     │  ── seals each entry                │
       └────────────────────────▶ │     │  ── raises alerts                   │
                                  │     ▼                                     │
                                  │  Evidence folder (one writer)             │
                                  └─────┬───────────────┬─────────────────────┘
                                        │               │
                    3. allowed calls go on              │ 4. hashes only
                                        ▼               ▼
                              ┌──────────────┐  ┌─────────────────────────┐
                              │ AI provider  │  │ Timestamp authority     │
                              │ (OpenAI, ...)│  │ + write-once copies     │
                              └──────────────┘  └─────────────────────────┘

   A SEPARATE machine runs the watchdog. It alerts you if Witness goes quiet.
```

Four things to remember:
1. **Agents only reach the AI provider through Witness.** If they can go around it, Witness cannot protect anything.
2. **If Witness cannot record a call, the call is refused.** The gateway fails closed.
3. **Evidence stays on your server.** Only hashes go to the timestamp authority.
4. **A person, not an agent, decides what agents may do.** Agent keys cannot sign in, approve, unfreeze or change policy.

---

## 3. Pick your setup

| Setup | Who runs it | Files | Use when |
| --- | --- | --- | --- |
| **A. One server, with HTTPS** | PegBit or the customer | `deploy/hosting/` | Pilots and mid-size customers. Several workspaces can share one server. **This runbook follows A.** |
| **B. Inside the customer's network** | Customer | `deploy/docker-compose.yml` | Customers who will not let AI traffic leave their network. |
| **C. Kubernetes** | Customer | `deploy/k8s/deployment.yaml` | Customers that already run Kubernetes. |

Notes for B and C are at the end of Part 5.

---

## 4. Before you start

Tick every line before Step 1.

- [ ] **A Linux server** with Docker and Docker Compose. For a pilot: 2 CPUs, 4 GB memory, 50 GB disk. Witness handles about 120 decisions per second per workspace.
- [ ] **A separate machine** from the one the AI agents run on. Agents must have no admin rights on the Witness server, no shell on it, and no access to the Docker socket. (See [SEPARATION.md](SEPARATION.md), rule 1.)
- [ ] **A web address** (for example `witness.example.com`) with a DNS record pointing at the server.
- [ ] **Open ports in:** 80 and 443 (certificates and the console), and 8443 (the model gateway; one more port for each extra workspace). SSH only from your admin addresses. **Never open port 3001 or 8081.**
- [ ] **Open ports out:** HTTPS to your AI provider, and HTTP to the timestamp authority (`timestamp.digicert.com`, port 80).
- [ ] **A correct clock** on the server (use NTP). Timestamps and logs depend on it.
- [ ] **Access to the Witness software.** The container image `ghcr.io/pegbitstudio/witness:1.3.0` is published but **private**. Ask PegBit for pull access (a read token for `ghcr.io`), then sign in with `docker login ghcr.io`. Or ask for access to the code and build on the server with `--build` (Step 7). The Python and TypeScript packages are not on public registries.
- [ ] **A secrets store** (a password manager or secret manager) for the keys in Step 2.
- [ ] **A list of people** and the role each needs (see the table in Part 11).
- [ ] **An alert destination** (Slack, Teams, Splunk, a syslog server, or a webhook).
- [ ] **Write-once storage** for timestamp receipts: an S3 bucket with Object Lock in compliance mode, or a write-once folder.
- [ ] **An uptime service** (Healthchecks.io, Better Stack, Cronitor or similar) and a **second machine** for the watchdog.
- [ ] **A change window**, and the name of the person who can say "stop".

---

## 5. Install, step by step

Run these on the Witness server. In every example, **`acme`** is the example workspace name and `witness.example.com` is the example address. Replace them with your own.

### Step 1. Get the files

```bash
git clone <the repository address PegBit gave you> pegbit-witness
cd pegbit-witness
git checkout <the release tag PegBit gave you>
```

For easier commands later, add this shortcut (it runs Witness commands inside the container):

```bash
alias witness='docker compose -f deploy/hosting/docker-compose.yml exec witness node --experimental-strip-types src/cli.ts'
```

> **Check:** `ls deploy/hosting` shows `Caddyfile`, `docker-compose.yml`, `policy.default.json`, `workspaces.json` and `.env.example`.

### Step 2. Make the keys

Each workspace needs one key per role, and the server needs one admin key. Make new keys for production. Never reuse staging keys.

```bash
cd deploy/hosting
for name in WITNESS_API_KEY ACME_AGENT_KEY ACME_APPROVER_KEY ACME_OPERATOR_KEY ACME_AUDITOR_KEY; do
  echo "$name=$(openssl rand -hex 32)"
done
```

Then:
1. Copy the output into your secrets store first.
2. Run `cp .env.example .env && chmod 600 .env`.
3. Paste the keys into `.env`. Set `WITNESS_DOMAIN` to your address and `WITNESS_VERSION` to the release you were given.

| Key | Who holds it | What it can do |
| --- | --- | --- |
| `WITNESS_API_KEY` | The security owner only | Opens every workspace. Keep it as the **emergency key**. The server refuses to start if it is shorter than 16 characters. |
| `…_AGENT_KEY` | The AI apps | Use the gateway and the tool checks. Nothing else. |
| `…_APPROVER_KEY` | The risk desk | Read, approve or deny held actions, and freeze agents. Cannot unfreeze or change policy. |
| `…_OPERATOR_KEY` | The platform team | Everything in its workspace, including policy and unfreezing. |
| `…_AUDITOR_KEY` | Auditors and the watchdog | Read everything and download reports. Cannot change anything. |

> **Warning:** Keys never go in `workspaces.json`. Witness refuses to start if you put one there.
> **Check:** `grep -c "=" .env` shows the keys are filled in, and `ls -l .env` shows `-rw-------`.

### Step 3. Name your workspace

Open `deploy/hosting/workspaces.json`. The shipped file has two example customers (`acme` and `globex`). For one customer, use this:

```json
{
  "workspaces": [
    {
      "id": "acme",
      "name": "Acme Financial",
      "dataDir": "/data/witness/acme",
      "policy": "/etc/witness/policies/acme.json",
      "keys": [
        { "role": "agent",    "name": "acme-agents",    "keyEnv": "ACME_AGENT_KEY" },
        { "role": "approver", "name": "acme-risk-desk", "keyEnv": "ACME_APPROVER_KEY" },
        { "role": "operator", "name": "acme-platform",  "keyEnv": "ACME_OPERATOR_KEY" },
        { "role": "auditor",  "name": "acme-audit",     "keyEnv": "ACME_AUDITOR_KEY" }
      ],
      "proxy": {
        "port": 8081,
        "upstream": "https://api.openai.com",
        "upstreamKeyEnv": "ACME_PROVIDER_KEY"
      },
      "alerts": [
        { "type": "slack", "url": "https://hooks.slack.com/services/REPLACE/WITH/YOURS" }
      ]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | A short name with no spaces. It becomes the evidence folder name. |
| `dataDir` | Where this workspace's evidence lives, inside the container. |
| `policy` | The policy file (Step 4). |
| `keys[].keyEnv` | The **name** of the setting in `.env` that holds the key. |
| `proxy.upstream` | The AI provider behind the gateway. |
| `proxy.upstreamKeyEnv` | The setting that holds **your real AI provider key**. The gateway keeps it, so agents never hold it. |
| `alerts` | Where alerts go. Other types: `teams`, `splunk`, `webhook`, `syslog`, `file`. The webhook address is a secret, so keep this file private. |

Now make the other files match:

1. **`.env`:** add a line `ACME_PROVIDER_KEY=` followed by your AI provider key.
2. **`docker-compose.yml`:** under `witness` → `environment`, add `- ACME_PROVIDER_KEY=${ACME_PROVIDER_KEY:?set ACME_PROVIDER_KEY in .env}`.
3. **Using one customer only?** Also remove the second customer everywhere, or Docker will refuse to start:
   - delete the `globex` block in `workspaces.json`;
   - delete the three `GLOBEX_…` lines in the `environment` list of `docker-compose.yml`, and the `GLOBEX_…` lines in `.env`;
   - delete `"8444:8444"` from the Caddy `ports`, and `"8082"` from the Witness `expose` list;
   - delete the `:8444` block in `Caddyfile`.

> **Check:** `docker compose -f docker-compose.yml --env-file .env config > /dev/null && echo OK` prints `OK`. (A missing key shows up here as "required variable … is missing".)

### Step 4. Write the starting policy

Copy the starter and make it yours:

```bash
cp policy.default.json policy.acme.json
```

Open `policy.acme.json`. In `docker-compose.yml`, change the policy line under `volumes` to:

```yaml
      - ./policy.acme.json:/etc/witness/policies/acme.json:ro
```

Use this as your starting point. It starts in **watch mode** and registers one example agent:

```json
{
  "tenantId": "acme",
  "systemId": "claims-assistant",
  "mode": "watch",
  "untrustedSensitiveAction": "review",
  "tools": {
    "search_knowledge_base": { "capabilities": ["read"], "outputTrusted": true },
    "fetch_vendor_document": { "capabilities": ["read"] },
    "read_file":             { "capabilities": ["read"], "pathArg": "path", "outputTrusted": true },
    "send_email":            { "capabilities": ["external_send"], "destinationArg": "to", "outputTrusted": true },
    "write_file":            { "capabilities": ["write"], "pathArg": "path" },
    "run_command":           { "capabilities": ["execute"], "commandArg": "command" }
  },
  "agents": {
    "claims-bot": {
      "allowedTools": ["search_knowledge_base", "fetch_vendor_document", "send_email"],
      "allowedDestinations": ["acme.example"],
      "mayReadSecrets": false
    }
  },
  "decoys": ["AKIAFAKEFAKEFAKE0000"]
}
```

| Setting | Meaning |
| --- | --- |
| `tenantId` | Your organisation's name. **It cannot be changed after the first start.** Set it now. |
| `mode` | `watch` or `enforce`. The shipped starter is `enforce`. Use `watch` for the first week. |
| `untrustedSensitiveAction` | What happens when an agent reads outside content, then tries something sensitive: `review` (a person decides) or `block`. |
| `tools` | Every tool an agent may ever use. **A tool that is not listed is blocked.** Remove the ones you do not use. |
| `capabilities` | What a tool does: `read`, `write`, `execute` or `external_send`. |
| `agents` | Every agent. **An agent that is not listed is blocked.** Use the exact name your app sends. |
| `allowedDestinations` | Where the agent may send things (email domains and so on). |
| `decoys` | Fake secrets, planted where an agent should not look. If an agent uses one, Witness flags it. Make up your own, never use real secrets, and never use the example above. |

> **Warning:** The policy file is read the first time Witness starts. After that, edits you make in the console are kept as new versions in the evidence folder. To force the file to load again, add `"forcePolicyFromConfig": true` to the workspace in `workspaces.json`.
> **Check:** a mistake in the policy stops the server from starting and prints the reason, so you will see it in Step 7.

### Step 5. Set the web address

`Caddyfile` already sends port 443 to the console and API, and port 8443 to the model gateway. Caddy gets and renews the HTTPS certificate by itself.

Check that:
1. `WITNESS_DOMAIN` in `.env` is your address.
2. The DNS record points at this server.
3. Ports 80 and 443 are open (Caddy needs 80 to prove the address is yours).

### Step 6. Add the recommended settings

Do these now. They are cheap now and painful later.

**a) Outside uptime check.** In `.env`, set `WITNESS_HEARTBEAT_URL` to the address your uptime service gives you. Witness pings it every minute. The service alerts you when the pings stop.

**b) Write-once copies of timestamp receipts.** In `.env`, set:

```
WITNESS_RECEIPT_COPY_S3=my-bucket@eu-west-2/witness/
AWS_ACCESS_KEY_ID=…
AWS_SECRET_ACCESS_KEY=…
```

Use a bucket with Object Lock in compliance mode, and keys that can only write to it. Without this, someone with full control of the server could delete the newest receipts together with the entries they cover.

**c) Personal sign-in.** Shared role keys are fine to start. For production, move people to their own sign-in (see [SIGN_IN.md](SIGN_IN.md)):
- *Company login (OpenID Connect):* set the `WITNESS_OIDC_…` settings. Groups become roles.
- *Named accounts (any email address, no company login needed):* these are on by default when access keys are in use, and the accounts are kept in `/data/witness/users.json`. Sign in once with the admin key, open **People**, and invite yourself as **Administrator**. Then invite everyone else (one list, one role each). Each person opens their one-time link, chooses their own password and scans a QR code with an authenticator app. To email the links automatically, add `WITNESS_SMTP_URL` and `WITNESS_MAIL_FROM` to the `environment` list (see [PEOPLE.md](PEOPLE.md)), then use **Send test email**. The command-line way (`witness users add grace@acme.example --role approver`) still works.
- Each person has a **My account** page to change their own password, set up their authenticator app again and sign out everywhere. People stay signed in while they use the console, and an update or restart does not sign them out.
- When everyone can sign in as themselves, add `- WITNESS_SHARED_SIGNIN=off` to the `environment` list. The admin key then stays as the emergency key, and every use of it is sealed.

### Step 7. Start it

If you have pull access to the published image (see Part 4), first check its signature. The command is in [UPDATING.md](UPDATING.md) under "Before you update". Then:

```bash
docker compose -f deploy/hosting/docker-compose.yml --env-file deploy/hosting/.env up -d
```

If you are building from the code, add `--build`:

```bash
docker compose -f deploy/hosting/docker-compose.yml --env-file deploy/hosting/.env up -d --build
```

> **Check:** `docker compose -f deploy/hosting/docker-compose.yml ps` shows `witness` as **healthy** and `caddy` as running. If `witness` keeps restarting, run `docker compose -f deploy/hosting/docker-compose.yml logs witness`. The reason is printed plainly (a missing key, a policy mistake, a port in use).

### Step 8. Check it works

Run these from your own computer. Use your real address and keys.

```bash
export WITNESS_URL=https://witness.example.com

# 1. It is alive.
curl -s $WITNESS_URL/api/health
#   {"ok":true,"auth":"required"}

# 2. It refuses a caller with no key.
curl -s -o /dev/null -w "%{http_code}\n" $WITNESS_URL/api/status
#   401

# 3. It answers an auditor, and the gateway fails closed.
curl -s -H "Authorization: Bearer $ACME_AUDITOR_KEY" $WITNESS_URL/api/status
#   JSON that includes "version", "count", "anchors" and  "proxy":{"failMode":"closed"}

# 4. The model gateway refuses a caller with no gateway key.
curl -s -X POST $WITNESS_URL:8443/v1/chat/completions
#   {"error":{"type":"witness_unauthorized","message":"Missing or wrong x-witness-key header for the Witness gateway"}}

# 5. An agent that is not in the policy is blocked.
curl -s -X POST $WITNESS_URL/v1/guard/decide \
  -H "Authorization: Bearer $ACME_AGENT_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"stranger","sessionId":"check-1","tool":"read_file","args":{"path":"a.txt"}}'
#   403, with "allowed":false

# 6. The certificate is valid.
curl -vI $WITNESS_URL 2>&1 | grep -E "expire date|HTTP/"
```

Then open `https://witness.example.com/console/` in a browser, choose to sign in with a key, and use the **operator key**.

> **Check:** all six answers match, and the console opens. If one fails, go to Part 8.

### Step 9. Connect your apps

1. **Point the model base address at the gateway** and send the agent key in a header. The gateway holds the real AI provider key, so the app gets a placeholder:

```python
from openai import OpenAI
import os

client = OpenAI(
    api_key="not-used",                                  # the gateway adds the real key
    base_url="https://witness.example.com:8443/v1",
    default_headers={"x-witness-key": os.environ["WITNESS_AGENT_KEY"]},
)
```

```typescript
import OpenAI from "openai";

export const client = new OpenAI({
  apiKey: "not-used",
  baseURL: "https://witness.example.com:8443/v1",
  defaultHeaders: { "x-witness-key": process.env.WITNESS_AGENT_KEY! },
});
```

Other providers use the base address their own SDK expects, so match it to the `upstream` you set in Step 3.

2. **Send tool calls for a decision** before the tool runs. Use the SDK (`WitnessGuardClient` in the Python package) or call `POST /v1/guard/decide` as in Step 8. A `403` means "do not run it".

3. **Remove the AI provider key from the apps.** Then rotate it, so any copy an app kept stops working. (See [SEPARATION.md](SEPARATION.md), rule 3.)

4. **Close the side door.** Use a firewall so agents' machines can reach the AI provider only through the Witness server. Make sure apps stop when Witness is down, and **never fall back to calling the AI directly**. Otherwise an outage switches oversight off instead of stopping the agent.

> **Check:** make one test request from the app. The console's **Activity** page shows it within a few seconds, and **Agents** shows the agent name.

### Step 10. Start the outside alarm

On a **different machine** (not the Witness server, not an agent host), run the watchdog with an **auditor** key. It alerts you when Witness is unreachable, the evidence fails verification, timestamps fall behind, the record goes quiet, or an agent goes silent.

```bash
WITNESS_URL=https://witness.example.com \
WITNESS_API_KEY=<the auditor key> \
WITNESS_SLACK_WEBHOOK=<your webhook> \
witness watchdog --every 60 --quiet-after 60 --agent-quiet-after 360
```

On a machine without the `witness` shortcut, run the same command through the Witness image, or run `node --experimental-strip-types src/cli.ts watchdog …` from a copy of the code. To run it from cron instead, use `--once` (it exits with 1 when anything is wrong).

> **Check:** stop Witness for two minutes (`docker compose … stop witness`), confirm the alert arrives, then start it again and confirm the "resolved" alert.

### Notes for setups B and C

**B. Inside the customer's network** (`deploy/docker-compose.yml`)
- One workspace. Set `WITNESS_API_KEY` and the role keys with `WITNESS_AGENT_KEYS`, `WITNESS_APPROVER_KEYS`, `WITNESS_OPERATOR_KEYS` and `WITNESS_AUDITOR_KEYS` (comma-separated; add a name with `name:key`).
- It listens on `127.0.0.1:3001` (console and API) and `127.0.0.1:8080` (gateway) only. Put a TLS reverse proxy in front and start Witness with `--trust-proxy --secure-cookies`.
- Mount your policy at `/etc/witness/policy.json`. Set `WITNESS_UPSTREAM_KEY` so the gateway holds the provider key.

**C. Kubernetes** (`deploy/k8s/deployment.yaml`)
- Create the secret and the policy ConfigMap named at the top of that file, then apply it.
- Pin a real version in `image:`, never `latest`.
- Keep **one replica**. Two writers on one evidence chain would break it. The file uses the `Recreate` strategy for this reason.
- Add `--trust-proxy` and `--secure-cookies` to `args`, and put an ingress with TLS in front.

---

## 6. The watch week, then going live

Do not switch on blocking on day 1. First learn what your agents really do.

| Day | What to do | Done when |
| --- | --- | --- |
| **1. Start** | Policy in `"mode": "watch"`. Connect the apps (Step 9). Nothing is blocked. | Entries appear in **Activity**. |
| **2 to 5. Tune** | Open **Review & tune** every day. For each flagged item, mark it a real problem or a false alarm. Fix the policy in **Policy & integrations → Edit policy**: add missing tools, correct agent names and destinations. | A full day passes with no unexplained "would have blocked". |
| **6. Drill** | With a test agent, try something the policy forbids (for example read a decoy secret or a `.env` file). Confirm the alert arrives. Freeze the agent, confirm it is stopped, then unfreeze it. Run a backup and a restore test (Part 7). | The alert, the freeze and the restore all work. |
| **7. Go live** | Switch to enforce (below). Tell the app teams. Watch **Activity** closely for the first day. | Real actions are allowed, forbidden ones are blocked. |

**Switch to enforce.** In the console: **Policy & integrations → Edit policy**, change `"mode": "watch"` to `"mode": "enforce"`, give your name and a reason, and save. The change is sealed in the evidence. Or from a terminal (operator key):

```bash
curl -s -X PUT $WITNESS_URL/api/policy \
  -H "Authorization: Bearer $ACME_OPERATOR_KEY" -H "Content-Type: application/json" \
  -d '{"policy": { …the full policy with "mode": "enforce"… }, "reason": "End of watch week"}'
```

**Go-live checklist.** Every line must be ticked.

- [ ] Step 8 checks all pass, from outside the server.
- [ ] Agents reach the AI provider **only** through Witness (firewall rule tested).
- [ ] The AI provider key is held by the gateway and removed from the apps.
- [ ] Apps stop when Witness is down. They never call the AI directly.
- [ ] Every agent and tool in real use is in the policy. Decoys are your own.
- [ ] People sign in as themselves, or the shared keys are held by named owners.
- [ ] Alerts arrive at the right place (test: `curl -s -X POST $WITNESS_URL/api/alerts/test -H "Authorization: Bearer $ACME_OPERATOR_KEY"`).
- [ ] Timestamp receipts are copied to write-once storage.
- [ ] The watchdog and the uptime service both alert a real person.
- [ ] A backup ran and a **restore was tested** (Part 7).
- [ ] Freeze and unfreeze were drilled by the people who will use them.
- [ ] The security owner has signed (Part 12).

---

## 7. Day-to-day operations

**What to do, and when**

| When | Task | How |
| --- | --- | --- |
| **Every day** | Look at **Overview** and **Approvals**. Clear held actions. | Console |
| **Every day** | Make sure alerts and watchdog messages reached a person. | Alert channel |
| **Every week** | Verify the evidence. | `witness verify /data/witness/acme/evidence.jsonl` (see below) |
| **Every week** | Check disk space, backups and that timestamps are current. | `df -h`, the backup log, **Evidence & integrity** |
| **Every month** | Restore a backup to a test machine and verify it. | See "Restore" below |
| **Every month** | Review who has access. Disable people who left. | `witness users list` and `disable` |
| **Every quarter** | Rotate keys. Run the freeze drill again. | See "Rotate keys" below |

**Verify the evidence.** The result must say `CHAIN INTACT`:

```bash
witness verify /data/witness/acme/evidence.jsonl
```

It also checks the timestamp receipts next to the file (`anchors.jsonl`). To check against your write-once copies, download them to a folder and add `--copies <folder>`. In the console, **Evidence & integrity → Verify now** does the same check.

**Check the health at a glance.** `GET /api/status` (with an auditor key) shows the version, the number of entries, the last timestamp, the receipt copies, frozen agents and the gateway mode.

**Back up.** The Docker volume `pegbit-witness-hosted-evidence` holds everything: `evidence.jsonl`, `anchors.jsonl`, `policy-history.jsonl`, and `users.json` (named accounts) and `sessions.json` (who is signed in). Evidence only grows, so an incremental copy is enough. Copy it **off the server** every day. For example:

```bash
docker run --rm -v pegbit-witness-hosted-evidence:/data:ro -v "$PWD":/backup alpine \
  tar czf /backup/witness-$(date +%F).tgz -C /data .
```

**Restore** (use this for a lost disk, and for the monthly test):
1. Stop Witness: `docker compose -f deploy/hosting/docker-compose.yml stop witness`.
2. Put the saved files back into the volume (the reverse of the backup command).
3. Run `witness verify` on the restored `evidence.jsonl`. It must say `CHAIN INTACT`.
4. Start Witness. Make one test call. **Activity** should show the new entry numbered after the old ones.

**Rotate keys.**
1. Make new keys (Step 2) and put them in your secrets store.
2. Change them in `.env` and run `docker compose … up -d`. The old keys stop working at once.
3. Give the new agent key to the apps, then restart the apps.
4. Everyone signs in to the console again, because a restart ends all sessions.
5. After moving the AI provider key to the gateway, rotate the provider key too.
6. When a person leaves: `witness users disable <email>`, and rotate any shared key they knew.

**Update.** Follow [UPDATING.md](UPDATING.md): read the notes, back up, check the signature, update staging first, then production. Pin an exact version in `WITNESS_VERSION`. Never use `latest` in production. The easiest safe way is the helper script `update-witness.sh` (it checks the signature, backs up, restarts, checks health, goes back by itself if anything is wrong, and writes `update-log.txt`): see "Update with the helper script" in UPDATING.md. To be told when a newer version exists, set `WITNESS_UPDATE_CHECK=1` (off by default; it only reads a public release list and installs nothing). To roll back, set the old version and restart. A restart takes a few seconds, and agents set up fail-safe are refused during it, so update at a quiet time.

**Logs.** `docker compose -f deploy/hosting/docker-compose.yml logs witness`. Failed sign-ins are logged with the client address. The shipped compose file keeps 5 files of 50 MB each.

**Capacity.** One server, one writer per workspace, about 120 decisions per second per workspace, each saved to disk before it is answered. For more, add workspaces or run another server. There is no automatic failover (Part 10).

---

## 8. When something goes wrong

**First rule:** when in doubt, **freeze the agent**, keep the evidence folder as it is, and ask a second person before you change anything.

| What you see | What it means | What to do |
| --- | --- | --- |
| **Verify says the chain is broken** (`witness verify`, or the watchdog's "Evidence failed verification") | An entry was changed, removed or reordered, or the disk is damaged. | 1. Do not restart, repair or overwrite anything. 2. Make a read-only copy of the evidence folder. 3. Check it against the write-once receipt copies (`--copies`) and the last backup. 4. Tell the security owner and PegBit. 5. Restore the last good backup only after the copy is safe. |
| **Alert: Witness is unreachable** | Witness is down, or the network to it is. Agents are refused (they fail closed). | Check `docker compose … ps` and `logs witness`. Check the disk is not full and that Caddy is running. Restart with `up -d`. Confirm with Step 8. |
| **Agents are all refused** | Witness is down, or the policy does not list them. | Check Step 8 test 3. Check the agent name matches the policy exactly. |
| **An agent is doing something wrong** | A rule is missing, or the agent was tricked. | 1. **Freeze it** in the console (**Agents**). 2. Look at its entries in **Activity**. 3. Fix the policy. 4. Unfreeze it (operator key). |
| **A key was leaked** | Someone outside has a key. | Rotate that key now (Part 7). If it was the agent key, check **Activity** for entries you do not recognise. If it was the AI provider key, rotate it at the provider. |
| **A person's access must end** | Someone left or was suspended. | In the console, **People**, then **Switch off** or **Remove** beside their name (ends their open sessions within a minute). Or `witness users disable <email>`. Rotate shared keys they knew. |
| **Alert: timestamps have stopped** | Witness cannot reach the timestamp authority. Entries are still recorded and will catch up. | Check the server can reach `timestamp.digicert.com` on port 80 and that the clock is right. |
| **Alert: receipt copies are behind** | The write-once copy is failing. | Check the bucket name, region and keys. |
| **The disk is full** | Witness cannot save, so the gateway refuses calls. | Free space or enlarge the disk, then restart. Never delete evidence files. |
| **The certificate failed** | Caddy cannot prove the address is yours. | Check the DNS record and that ports 80 and 443 are open. |
| **"Too many failed sign-ins"** | Someone (or a script) is guessing keys. | Wait 10 minutes. Check the logs for the address. People with named accounts lock for 15 minutes after 5 wrong tries. |
| **Alerts do not arrive** | A webhook address is wrong or has expired. | Send a test: `POST /api/alerts/test` with an operator key. Fix the address in `workspaces.json` and restart. |
| **The console shows nothing after a restart** | Sessions are kept in memory, so a restart signs everyone out. | Sign in again. |
| **A policy edit was rejected** | For example, `tenantId` cannot change after the first start. | Read the message. Put the original value back. |

**After any incident:** write down what happened and when, keep the evidence folder, and record the fix. Witness already sealed the freezes, approvals and policy changes, so your notes can point to them.

---

## 9. Security checklist

- [ ] Witness runs on its own machine or container, under its own account. Agents have no admin rights there, no shell, and no Docker socket.
- [ ] Agents reach the AI provider only through Witness. A firewall enforces it.
- [ ] The gateway holds the AI provider key. Agents hold only their Witness agent key.
- [ ] Agents stop, rather than call the AI directly, when Witness is down.
- [ ] The watchdog runs on a different machine, and the uptime service is on.
- [ ] Only ports 80, 443 and the gateway ports are open to the world. Ports 3001, 8081 and 8082 are not.
- [ ] `.env` is readable only by the person who runs the server. Keys are also in the secrets store.
- [ ] `--no-auth` is never used.
- [ ] People sign in as themselves. Shared keys are held by named owners, or switched off.
- [ ] The container runs read-only with `no-new-privileges` (the shipped compose file does this).
- [ ] The host disk is encrypted. (Witness relies on the host for encryption at rest.)
- [ ] `WITNESS_SECOND_OPINION` stays off unless the customer has agreed that outside content may be sent to Anthropic for a second look.
- [ ] Receipts are copied to write-once storage. The Witness host's admins cannot delete them.
- [ ] Backups go off the server, and a restore has been tested.

---

## 10. What Witness does not do yet

Be plain with customers about these.

- **Pilot software.** There is no SOC 2 report yet.
- **No public packages.** Release 1.3.0 is published, but its container image is private (pull access on request). The Python and TypeScript packages are not on public registries.
- **One server per deployment, one writer per workspace.** There is no automatic failover. Plan backups and a restore.
- **Sessions are in memory.** A restart signs everyone out.
- **No metrics endpoint.** Use `/api/status`, the watchdog and the heartbeat.
- **Company login has only been tested with a stand-in provider.** Try it with your real provider before you rely on it.
- **Throughput is about 120 decisions per second per workspace.**
- **The offline verifier checks the chain, not the timestamp receipts.** Use `witness verify` to check receipts.
- **Certificate revocation is not checked online** when checking timestamp receipts.
- **An agent with admin rights on the same machine can still act outside Witness's view.** This is why separation comes first.
- **Witness gives evidence, not a certificate.** It does not certify compliance with any law or standard.

---

## 11. Quick reference

**Roles**

| Role | Can | Cannot |
| --- | --- | --- |
| `agent` | Use the gateway and tool checks | Sign in, read evidence, approve, unfreeze, change policy |
| `auditor` | Read everything, download the PDF report | Change anything |
| `approver` | Everything an auditor can, plus approve or deny held actions and freeze agents | Unfreeze, change policy |
| `operator` | Everything in its own workspace, including policy and unfreezing | Reach other workspaces |
| Admin key | Opens every workspace. Use it as the emergency key | Should not be used day to day |

Held actions wait 2 minutes for an answer (4 minutes for two-person approvals), then are refused.

**Ports**

| Port | What | Open to the world? |
| --- | --- | --- |
| 80 | Caddy (certificates) | Yes |
| 443 | Console, API and tool checks | Yes |
| 8443 (8444, …) | One model gateway per workspace | Yes, to your agents only |
| 3001 | Witness console and API (inside Docker) | **No** |
| 8081 (8082, …) | Gateway behind Caddy (inside Docker) | **No** |

**Files on the server**

| File | Where | What |
| --- | --- | --- |
| `evidence.jsonl` | `/data/witness/<id>/` | The record |
| `anchors.jsonl` | `/data/witness/<id>/` | Timestamp receipts |
| `policy-history.jsonl` | `/data/witness/<id>/` | Every policy version |
| `users.json` | `/data/witness/` (if used) | Named accounts (password hashes) |
| `sessions.json` | `/data/witness/` (if used) | Who is signed in (hashes only). Safe to lose: everyone signs in again |
| `.env` | `deploy/hosting/` | Keys. Private |
| `workspaces.json` | `deploy/hosting/` | Workspaces. Holds webhook addresses, so keep it private |

**Commands** (with the `witness` shortcut from Step 1)

| Command | What it does |
| --- | --- |
| `witness version` | Shows the running version |
| `witness verify <evidence.jsonl or bundle.json>` | Checks the chain and the receipts, and **fails (exit 3) if the receipts are missing**. Add `--copies <folder>` to check the write-once copies, or `--chain-only` to check the chain alone (proves less) |
| `witness export-bundle <evidence.jsonl>` | One file with the evidence and its receipts, for an auditor (the console's **Export evidence** makes the same). See [EVIDENCE_EXPORT.md](EVIDENCE_EXPORT.md) |
| `witness check --config workspaces.json --env-file .env` | Tests a setup before starting it and lists every problem at once. See [MONITORING.md](MONITORING.md) |
| `witness research-export <file>` | Counts and event types only, nothing private, for reporting |
| `witness users add <email> --role <role> --name "<Name>"` | Makes a person's account (roles: auditor, approver, operator, admin) |
| `witness users list` · `disable` · `enable` · `reset` · `remove` | Manages accounts |
| `witness watchdog --every 60 …` | The outside alarm (run on another machine) |

**Settings that matter** (in `.env` or `docker-compose.yml`)

| Setting | Use |
| --- | --- |
| `WITNESS_VERSION` | The exact release to run |
| `WITNESS_DOMAIN` | Your web address |
| `WITNESS_API_KEY` | The admin and emergency key |
| `<WORKSPACE>_AGENT_KEY`, `_APPROVER_KEY`, `_OPERATOR_KEY`, `_AUDITOR_KEY` | The role keys |
| `<WORKSPACE>_PROVIDER_KEY` | The AI provider key, held by the gateway (`proxy.upstreamKeyEnv`) |
| `WITNESS_HEARTBEAT_URL` | Outside uptime check |
| `WITNESS_RECEIPT_COPY_S3`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | Write-once receipt copies |
| `WITNESS_USERS_FILE`, `WITNESS_SESSIONS_FILE`, `WITNESS_OIDC_…`, `WITNESS_SHARED_SIGNIN=off` | Personal sign-in |
| `WITNESS_SMTP_URL`, `WITNESS_MAIL_FROM` | Emails invitations and password reset links ([PEOPLE.md](PEOPLE.md)) |
| `WITNESS_SECOND_OPINION`, `ANTHROPIC_API_KEY` | Optional second opinion (sends outside content to Anthropic) |
| `--trust-proxy`, `--secure-cookies` | Already set in the shipped compose file. Keep them behind Caddy or a load balancer |

---

## 12. Deployment record and sign-off

Fill this in at go-live and keep it with the evidence.

| Item | Value |
| --- | --- |
| Customer | |
| Workspace id | |
| Web address | |
| Witness version | |
| Server (host, region, size) | |
| Go-live date | |
| Mode at go-live (watch / enforce) | |
| Write-once receipt copies (where) | |
| Uptime service and watchdog machine | |
| Backup location and last restore test date | |

| Role | Name | Signature | Date |
| --- | --- | --- | --- |
| Installer | | | |
| Security owner | | | |
| Customer sponsor | | | |

---

### How this runbook was checked

On 11 November 2026 every Witness command in Steps 3, 4, 8 and 10 and Parts 6 and 7 was run against a live test server built from this repository: loading `workspaces.json` with a gateway and a provider key setting, the four roles, the starter policy blocking an unregistered agent, registering an agent, watch and enforce mode, freeze and unfreeze (including who may do each), `verify`, a backup and restore that carried the chain on, the alerts test, named accounts, and the watchdog. That check found and fixed two problems (the watchdog `--once` bug and a missing console when `--dashboard` was not given). The Docker files were checked with `docker compose config`. A full Docker run with HTTPS was not part of that check, so do Step 8 on your own server.
