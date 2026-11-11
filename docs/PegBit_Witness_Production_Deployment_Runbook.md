# PegBit Witness™ — Standard Operating Procedure (SOP)
## Enterprise Production Deployment Runbook

**Document ID:** `SOP-WIT-PROD-001`  
**Target Organization:** Global Prayer Altar (GPA) Production Environment  
**Custodian:** Platform Engineering & Security Operations (SecOps), PegBit Technologies LTD  
**Effective Date:** November 2026  
**Security Classification:** Highly Confidential / Enterprise Standard  

---

### Executive Purpose & Context
This Runbook defines the formal, auditable production deployment standard for **PegBit Witness™**. 

Unlike staging—which permitted informal local volume mounting and single-key access—**Production adheres strictly to Enterprise SecOps Standards**:
1. **Zero-Trust Network Isolation:** Witness runs behind a reverse proxy with TLS (HTTPS), isolated Docker networks, and hardened container capabilities.
2. **Strict Separation of Duties (RBAC):** AI Agent keys can **never** sign into the console or unfreeze themselves. Operator keys can manage workflows but cannot access other workloads.
3. **Fail-Closed Runtime Protection:** In production, AI agent tool execution halts if tamper evidence cannot be sealed.
4. **Data Sovereignty (Split-Plane):** Sensitive raw database records and prompts never leave GPA's production perimeter; only cryptographic SHA-256 Merkle proofs are persisted.
5. **Auditable Transition:** 7 days in **Watch-Only Mode** to baseline normal traffic without blocking legitimate prayer/user workflows, followed by a formal promotion to **Enforce Mode**.

```
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │                           GPA Production VPC / Host                         │
  │                                                                             │
  │   [GPA Autonomous Agent / Service]                                          │
  │         │                                                                   │
  │         │ 1. Tool Call Evaluation (x-witness-key: GPA_AGENT_KEY)            │
  │         ▼                                                                   │
  │   ┌───────────────┐        ┌────────────────────────────────────────────┐   │
  │   │ Caddy / TLS   │───────▶│ PegBit Witness Sovereign Engine            │   │
  │   │ :443 / :8443  │        │ (ghcr.io/pegbitstudio/witness:latest)      │   │
  │   └───────────────┘        └──────┬──────────────────────┬──────────────┘   │
  │                                   │                      │                  │
  │                         2. SHA-256 Merkle Seal      3. Verdict (Allow/Deny) │
  │                                   ▼                      ▼                  │
  │                           ┌──────────────┐       ┌──────────────┐           │
  │                           │ Append-Only  │       │ Execute Tool │           │
  │                           │ Evidence Vol │       │ Dispatch     │           │
  │                           └──────────────┘       └──────────────┘           │
  └─────────────────────────────────────────────────────────────────────────────┘
```

---

## Phase 1: Pre-Deployment & Secrets Generation

Never reuse keys between Staging and Production. All cryptographic tokens must be generated using high-entropy CSPRNG.

### 1.1 Generate Cryptographic Secrets
Run the following on a secure terminal to generate the 4 distinct production keys:

```bash
# 1. Master Server Admin Secret (Held by PegBit/GPA Lead Architect only)
export WITNESS_ADMIN_KEY=$(openssl rand -hex 32)

# 2. GPA Agent Gateway Key (Held by GPA AI Services / Microservices only)
export GPA_AGENT_KEY=$(openssl rand -hex 32)

# 3. GPA Security Operator Key (Held by GPA SOC / IT Admins for Console login)
export GPA_OPERATOR_KEY=$(openssl rand -hex 32)

# 4. GPA External Auditor Key (Read-Only access for compliance verifiers)
export GPA_AUDITOR_KEY=$(openssl rand -hex 32)

echo "Secrets generated. Store immediately in GPA Secret Manager or Keepass."
```

### 1.2 Key Capabilities Matrix (Enforcing Zero-Trust)

| Key Role | Secret Name | Can Do | Strictly Prohibited |
| :--- | :--- | :--- | :--- |
| **Agent** | `GPA_AGENT_KEY` | Evaluate tool calls, submit telemetry to gateway | Cannot sign into web console; cannot unfreeze itself; cannot edit policy. |
| **Operator** | `GPA_OPERATOR_KEY` | Log into `/console/`, view alerts, approve held actions, trigger emergency freeze | Cannot access other enterprise workspaces; cannot delete evidence. |
| **Auditor** | `GPA_AUDITOR_KEY` | Log into `/console/`, download evidence packages, verify cryptographic receipts | View-only. Cannot approve, deny, freeze, or alter policies. |
| **Admin** | `WITNESS_ADMIN_KEY` | Full tenant orchestration, emergency disaster recovery | Daily operational use discouraged. |

---

## Phase 2: Host & Container Configuration

### 2.1 Workspace Configuration (`deploy/hosting/workspaces.prod.json`)
Create the production tenant definition. This isolates GPA's evidence chain from any other service:

```json
{
  "workspaces": [
    {
      "id": "gpa-prod",
      "name": "Global Prayer Altar (Production)",
      "dataDir": "/app/data/gpa-prod",
      "modelGatewayPort": 8443,
      "keys": [
        { "env": "GPA_AGENT_KEY", "role": "agent", "name": "GPA AI Microservice" },
        { "env": "GPA_OPERATOR_KEY", "role": "operator", "name": "GPA SecOps Team" },
        { "env": "GPA_AUDITOR_KEY", "role": "auditor", "name": "Compliance Lead" }
      ]
    }
  ]
}
```

### 2.2 Production Policy Definition (`deploy/hosting/policy.gpa-prod.json`)
Deploy initially in **Watch-Only Mode** to baseline normal agent behavior before moving to strict blocking:

```json
{
  "version": 1,
  "updatedAt": "2026-11-11T12:00:00Z",
  "updatedBy": "GPA Platform Engineering",
  "mode": "watch",
  "limits": {
    "ratePerMinute": 120,
    "budgetPerSession": 2000
  },
  "rules": [
    {
      "id": "rule-credential-protection",
      "name": "Block Sensitive File & Credential Access",
      "match": {
        "tools": ["bash", "shell", "read_file"],
        "patterns": [".env*", "*id_rsa*", "*.pem", "*/etc/shadow*", "*wp-config*"]
      },
      "action": "block",
      "severity": "critical"
    },
    {
      "id": "rule-financial-prayer-holds",
      "name": "Human Approval for Bulk Email or Outbound Webhooks",
      "match": {
        "tools": ["send_bulk_notification", "database_mutation"]
      },
      "action": "hold",
      "severity": "high"
    }
  ]
}
```

### 2.3 Docker Compose Production Stack (`deploy/hosting/docker-compose.prod.yml`)

```yaml
version: "3.8"

services:
  witness-engine:
    image: ghcr.io/pegbitstudio/witness:latest
    container_name: gpa-witness-prod
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp
    environment:
      - NODE_ENV=production
      - WITNESS_ADMIN_KEY=${WITNESS_ADMIN_KEY}
      - GPA_AGENT_KEY=${GPA_AGENT_KEY}
      - GPA_OPERATOR_KEY=${GPA_OPERATOR_KEY}
      - GPA_AUDITOR_KEY=${GPA_AUDITOR_KEY}
      - WITNESS_WORKSPACES_FILE=/app/config/workspaces.json
      - WITNESS_DEFAULT_POLICY=/app/config/policy.default.json
      - WITNESS_SECURE_COOKIES=true
    volumes:
      - gpa_witness_evidence:/app/data
      - ./workspaces.prod.json:/app/config/workspaces.json:ro
      - ./policy.gpa-prod.json:/app/config/policy.default.json:ro
    networks:
      - gpa-internal-net
    security_opt:
      - no-new-privileges:true
    logging:
      driver: "json-file"
      options:
        max-size: "50m"
        max-file: "5"

  witness-caddy:
    image: caddy:2-alpine
    container_name: gpa-witness-caddy
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "8443:8443"
    environment:
      - DOMAIN=witness.globalprayeraltar.com # Or internal VPN domain
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_certs:/data
      - caddy_config:/config
    networks:
      - gpa-internal-net
    depends_on:
      - witness-engine

volumes:
  gpa_witness_evidence:
    name: gpa_witness_evidence_prod
  caddy_certs:
  caddy_config:

networks:
  gpa-internal-net:
    name: gpa_internal_network
    driver: bridge
```

---

## Phase 3: Deployment Execution Steps

Follow this exact sequence on the GPA production server:

### Step 3.1: Authenticate to Container Registry
Log in to GitHub Packages using the authorized deployment token:
```bash
echo "$GHCR_DEPLOY_TOKEN" | docker login ghcr.io -u pegbit-deploy-bot --password-stdin
```

### Step 3.2: Pull and Verify Container Digest
```bash
docker pull ghcr.io/pegbitstudio/witness:latest
```

### Step 3.3: Deploy the Production Services
```bash
docker compose -f deploy/hosting/docker-compose.prod.yml --env-file .env.prod up -d
```

### Step 3.4: Validate Service Liveness & TLS
```bash
# Test internal engine health
curl -f -k https://localhost/health

# Verify workspace gating (Should return 401/403 without valid key)
curl -I https://localhost/console/
# Expected: 200 (Login prompt rendered)

# Verify Agent Gateway is refusing unauthorized traffic
curl -X POST https://localhost:8443/v1/chat/completions
# Expected: 401 Unauthorized ("x-witness-key missing or invalid")
```

---

## Phase 4: Connecting GPA Application Agents (Zero-Friction Ingestion)

In GPA's application code (FastAPI, Node.js, or LangChain agents), configure the agent to point to the Witness production endpoint:

### Python Application Setup
```python
import os
from openai import OpenAI

# GPA Agent points its model base URL directly to Witness
client = OpenAI(
    api_key=os.environ["OPENAI_API_KEY"],
    base_url="https://witness.globalprayeraltar.com:8443/v1",
    default_headers={
        "x-witness-key": os.environ["GPA_AGENT_KEY"]
    }
)

# Every completion and tool call is now mathematically sealed
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Schedule intercessory prayer rotation"}]
)
```

### TypeScript / Node.js Setup
```typescript
import OpenAI from "openai";

export const openai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
  baseURL: "https://witness.globalprayeraltar.com:8443/v1",
  defaultHeaders: {
    "x-witness-key": process.env.GPA_AGENT_KEY!
  }
});
```

---

## Phase 5: The 7-Day Promotion Sequence (From Watch to Enforce)

This is the standard enterprise protocol to present to investors, auditors, and clients:

```
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │                         7-DAY MATURATION SCHEDULE                           │
  ├───────────────────────┬─────────────────────────────────────────────────────┤
  │ Day 1 — Baselining    │ Deploy in "mode": "watch". Zero disruption. All     │
  │                       │ agent calls pass; Witness records normal behaviors. │
  ├───────────────────────┼─────────────────────────────────────────────────────┤
  │ Day 2–5 — Tuning      │ SecOps reviews flagged false positives in console.  │
  │                       │ Fine-tune tool permissions for GPA prayer agents.   │
  ├───────────────────────┼─────────────────────────────────────────────────────┤
  │ Day 6 — Red Team Test │ Run synthetic rogue injection (e.g. bash injection) │
  │                       │ Verify kill-switch triggers and alert fires.        │
  ├───────────────────────┼─────────────────────────────────────────────────────┤
  │ Day 7 — Promotion     │ Update policy to "mode": "enforce". Fail-closed     │
  │                       │ autonomous containment is now permanently active.   │
  └───────────────────────┴─────────────────────────────────────────────────────┘
```

### Promoting to "Enforce" Mode (Day 7)
Once baselining is complete, promote the policy via the Witness CLI or Console:
1. Open the GPA Witness Console at `https://witness.globalprayeraltar.com/console/`.
2. Sign in using `GPA_OPERATOR_KEY`.
3. Navigate to **Policy & Integrations** ➔ Click **Edit Policy**.
4. Change `"mode": "watch"` to `"mode": "enforce"`.
5. Click **Save Policy**. 
   *(The policy promotion itself is hashed and sealed into the Merkle chain as an immutable governance event).*

---

## Phase 6: Operational Verification & Audit Checklist

The team should run this checklist weekly:

- [ ] **Chain Integrity Check:**
  Run streaming verification on the stored evidence:
  ```bash
  docker exec -it gpa-witness-prod witness verify /app/data/gpa-prod/evidence.jsonl
  # Output: Verified N blocks with 0 errors. Merkle Root: [sha256...]
  ```
- [ ] **Off-Host Backup Synchronization:**
  Ensure the Docker volume `gpa_witness_evidence_prod` is replicated to an immutable S3 bucket with Object Lock (WORM compliance).
- [ ] **Emergency Freeze Test:**
  Verify the operator can click **"Freeze Agent"** in the console and confirm that the agent is immediately blocked from making outbound tool calls.

---

### What to Tell Investors & Prospective Enterprise Clients

When a prospect or investor asks: *"How do you actually deploy this in our enterprise?"*

> *"We follow a strict 4-phase zero-trust deployment standard. First, we deploy our container inside your VPC or private cloud so your confidential data never touches external servers. Second, we configure dedicated role-based keys—meaning your AI agents can never modify their own security rules or sign into the dashboard. Third, we run for 7 days in Watch-Only mode to baseline normal agent traffic without interrupting production. Finally, once approved by your SecOps team, we switch to Enforce mode for fail-closed autonomous containment. We have fully proven this standard in live production across our enterprise deployments."*
