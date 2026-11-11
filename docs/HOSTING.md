# Hosting PegBit Witness

Three ways to run Witness, from simplest to most managed. All three use the
same image and the same evidence format, so a customer can move between them.

| Option | Who runs it | Use when |
| --- | --- | --- |
| **Inside the customer's network** (`deploy/docker-compose.yml` or `deploy/k8s/`) | Customer | Regulated customers who will not let AI traffic leave their network. The default for banks and healthcare. |
| **Hosted by PegBit, one server, several customers** (`deploy/hosting/`) | PegBit | Pilots and mid-size customers. Each customer gets its own workspace, key and evidence folder. |
| **Cloud marketplace** (AWS / Azure) | Customer, bought through their cloud account | Enterprise procurement: the purchase counts against their cloud spend commitment. See `MARKETPLACE_LISTING.md`. |

## Hosted, with HTTPS and several workspaces

What you need: a Linux machine with Docker (2 vCPU, 4 GB RAM and 50 GB disk
covers a pilot), a DNS name pointing at it, and ports 80, 443, 8443 and 8444 open.

```bash
cp deploy/hosting/.env.example deploy/hosting/.env
```

Fill in `.env`. Generate each key with `openssl rand -hex 32`. Then edit
`deploy/hosting/workspaces.json` (one entry per customer or team) and start:

```bash
docker compose -f deploy/hosting/docker-compose.yml --env-file deploy/hosting/.env up -d --build
```

- **Console:** `https://<your domain>/console/`. The admin key opens every
  workspace and a workspace key opens only its own.
- **Model gateway per workspace:** `https://<your domain>:8443` (acme) and
  `:8444` (globex). Agents use it as their model base URL and send their
  workspace key as `x-witness-key`.
- **Tool gateway and SDK:** `https://<your domain>/v1/...`, with `"workspace": "<id>"`
  in the body.
- **Certificates:** Caddy gets them from Let's Encrypt and renews them automatically.

### How workspaces are kept apart

- Each workspace has its own evidence chain, anchors, policy history and gateway.
- No request can read across workspaces. A workspace key that asks for another
  workspace gets `403`, and the test suite checks this (`src/enterprise.test.ts`).
- Keys never go in `workspaces.json`. Each key names the environment variable
  that holds it (`keyEnv`), and Witness refuses to start if a key is written
  into the file.
- Console sessions are tied to the key that signed in, and cookies are
  `HttpOnly`, `SameSite=Strict` and `Secure`.

### Keys and roles

Each workspace gets one key per role, so the key an agent holds can never approve its own actions.

| Role | Can | Cannot |
| --- | --- | --- |
| `agent` | Use the tool gateway and model gateway | Sign in, read evidence, approve, unfreeze, change policy |
| `auditor` | Read everything, download the PDF | Change anything |
| `approver` | Auditor, plus approve or deny held actions and freeze agents | Unfreeze, change policy |
| `operator` | Everything in its workspace, including policy, unfreezing and imports | Other workspaces |

Give each key a `name` (a person or team). Approvals, freezes, unfreezes and policy changes made with that key are recorded under that name, whatever is typed in the console. The older single `apiKeyEnv` key still works and can do everything in its workspace; avoid giving it to agents.

### Which mode the hosted setup runs in

The hosted setup runs in **enforce** (blocking) mode, and each workspace's model gateway fails **closed**: if Witness cannot seal a call, the call is refused rather than passed through. The starter policy, `deploy/hosting/policy.default.json`, names no agents, so every tool call is blocked until you register your agents (Policy & integrations → Edit policy). It is never the demo policy, and it carries no decoy values: add your own. Use watch-only mode (next section) if you want recording first and blocking later.

### Watch-only mode for the first week

Set `"mode": "watch"` in the policy (or switch it in the console under Policy & integrations → Edit policy). Witness then records what it would have blocked or held, alerts on it, and lets agents carry on. A manual freeze still stops an agent. Switch to `"enforce"` when the team is happy with the policy; the switch is sealed in the evidence. A single agent can override the workspace with its own `mode`.

### Adding a customer

1. Generate one key per role and add them to `.env`, e.g. `INITECH_AGENT_KEY=...`, `INITECH_OPERATOR_KEY=...`.
2. Pass it through in `docker-compose.yml` under `environment`.
3. Add a workspace entry with its own `dataDir`, and a new gateway port if it needs one.
4. Add that port to the `Caddyfile` and the compose `ports`/`expose` lists.
5. Run `docker compose ... up -d` again. Other workspaces keep running their own evidence.

### Operating it

- **Backups:** the `pegbit-witness-hosted-evidence` volume holds everything.
  Evidence is append-only, so an incremental copy (restic, an EBS snapshot,
  Azure Backup) is enough. A backup can be checked offline with
  `witness verify <evidence.jsonl>`.
- **Health:** `GET /api/health` (no key needed) is used by the container health check.
- **Logs:** `docker compose logs witness`. Failed sign-ins are logged with the
  client address.
- **Upgrades:** pull, rebuild and restart. Evidence and policy history carry over,
  and policy edits made in the console survive restarts.
- **Behind a load balancer instead of Caddy:** keep `--trust-proxy` and
  `--secure-cookies`, terminate TLS at the load balancer, and turn off response
  buffering for `/api/stream`.

## What we have not done yet (be honest with buyers)

- No SOC 2 report yet. Hosted pilots should be described as pilots.
- One server per deployment. There is no clustering. Large customers should run
  their own instance (one per business unit if needed).
- Company login (OpenID Connect) and named accounts with authenticator codes are
  built (see [SIGN_IN.md](SIGN_IN.md)), but have only been tried with a stand-in
  provider, and SAML is not supported. Try your real provider before relying on it,
  or put Witness behind your identity-aware proxy.
- The production steps are in [PegBit_Witness_Production_Deployment_Runbook.md](PegBit_Witness_Production_Deployment_Runbook.md).
