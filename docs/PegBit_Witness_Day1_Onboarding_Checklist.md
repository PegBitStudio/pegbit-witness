# PegBit Witness™ — Day 1 Enterprise Onboarding & Deployment Checklist

This document is the official implementation checklist for Enterprise DevOps, SRE, and Platform Engineering teams deploying **PegBit Witness™** in production or pilot environments.

---

## 0. Architecture Selection Pre-Flight

Choose your primary ingestion pattern based on your organizational constraints:

| Mode | Integration Friction | Latency Added | Code Changes Required | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **A. Reverse Proxy Gateway (Recommended)** | 15 Minutes | < 2ms | **None** (Only change `baseURL`) | Existing production services using standard OpenAI / Anthropic SDKs |
| **B. Native SDK Wrapper (`@witness.trace`)** | 30 Minutes | 0ms (Async non-blocking) | 1-2 lines per model call | Multi-step agent loops, LangChain/LangGraph, or complex custom inference |
| **C. Hybrid** | 30 Minutes | < 2ms | Minimal | Edge gateway proxy + deep tracing on critical tool calls |

---

## 1. Container & Infrastructure Provisioning

### Step 1.1: Deploy Witness Sovereign Gateway
Deploy the lightweight container within your secure VPC:

```bash
# Pull and run the production image
docker run -d \
  --name pegbit-witness-proxy \
  -p 8080:8080 \
  -e UPSTREAM_URL="https://api.openai.com" \
  -e EVIDENCE_FILE="/var/log/witness/evidence.jsonl" \
  -v $(pwd)/evidence_data:/var/log/witness \
  ghcr.io/pegbit/witness:latest
```

Or deploy using the official [docker-compose.yml](../deploy/docker-compose.yml):
```bash
docker compose -f deploy/docker-compose.yml up -d
```

### Step 1.2: Verify Health Check
Ensure the proxy service is live and responsive:
```bash
curl -I http://localhost:8080/health
# Expected Output: HTTP/1.1 200 OK
```

---

## 2. Ingestion Routing & Zero-Code App Hookup

### Mode A: Redirecting Upstream Base URL (Zero Code)
In your application configuration (environment variables or secret manager), point the client's API base URL to the Witness proxy:

**TypeScript / Node.js:**
```typescript
import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
  baseURL: "http://localhost:8080/v1" // Point directly to PegBit Witness proxy
});
```

**Python:**
```python
import os
from openai import OpenAI

client = OpenAI(
    api_key=os.environ.get("OPENAI_API_KEY"),
    base_url="http://localhost:8080/v1" # Point directly to PegBit Witness proxy
)
```

### Mode B: Native SDK Interceptor
If you prefer in-process tracing without network hops:

**TypeScript:**
```typescript
import { wrapOpenAI } from "@pegbit/witness/integrations/openai.ts";
import OpenAI from "openai";

const client = wrapOpenAI(new OpenAI(), { systemId: "commercial-lending-v1" });
```

**Python:**
```python
from pegbit_witness.integrations.openai import wrap_openai
from openai import OpenAI

client = wrap_openai(OpenAI(), system_id="commercial-lending-v1")
```

---

## 3. Storage & Customer-Managed Encryption Keys (CMEK)

1. **Local Persistent Volume:** Ensure `/var/log/witness` is mounted to high-durability EBS (gp3/io2) or Persistent Volume Claim with OS `fdatasync()` enabled.
2. **Encryption at Rest:** Ensure the host filesystem uses AWS KMS CMEK or Azure Key Vault customer-managed keys.
3. **Split-Plane Integrity:** Verify that payloads contain only hashes, sequence numbers, and anonymized subject metadata.

---

## 4. RFC 3161 Timestamping & Ed25519 Key Setup

### Step 4.1: Generate Enterprise Signing Key Pair
```bash
# Generate Ed25519 corporate signing key
node --experimental-strip-types src/cli.ts keygen --out-private ./keys/witness_private.pem --out-public ./keys/witness_public.pem
```

### Step 4.2: Configure Public RFC 3161 TSA
Select your organization's trusted timestamp authority (TSA) endpoint:
- DigiCert TSA: `http://timestamp.digicert.com`
- Sectigo / Comodo: `http://timestamp.sectigo.com`
- FreeTSA: `https://freetsa.org/tsr`

---

## 5. Verification & Tamper-Detection Drill

Before going to production, execute the 60-second verification drill:

### Step 5.1: Generate Initial Evidence
Run a sample transaction through the proxy or SDK:
```bash
node --experimental-strip-types examples/enterprise_demo.ts
```

### Step 5.2: Cryptographic CLI Verification
```bash
node --experimental-strip-types src/cli.ts verify ./data/demo/commercial_credit_evidence.jsonl --chain-only
# (the demo file has no timestamp receipts, so this checks the chain only; real evidence is verified without --chain-only)
# Expected: ✔ Cryptographic Audit Chain is 100% VALID. (3 blocks continuous)
```

### Step 5.3: Air-Gapped Browser Verification
1. Open [apps/auditor-verifier/index.html](../apps/auditor-verifier/index.html) in Chrome or Firefox.
2. Disconnect your machine from the internet (air-gap simulation).
3. Drag and drop `./data/demo/commercial_credit_evidence.jsonl`.
4. Observe the green **CHAIN VALID & UNTAMPERED** banner.

### Step 5.4: Simulated Adversary Tampering Drill
Run the included tamper drill to demonstrate immediate failure when any byte is altered:
```bash
node --experimental-strip-types examples/tamper_demo.ts
# Expected: ✖ Tampering Detected! Block #1 prevHash mismatch.
```

---

## 6. CI/CD Compliance Gate Setup

Add the compliance gate to your repository to prevent PRs that introduce behavioral refusal drift or corrupt evidence chains:

In `.github/workflows/witness-compliance-gate.yml`:
```yaml
name: AI Compliance Gate
on: [push, pull_request]

jobs:
  witness-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 24 }
      - run: npm run test:all
      - run: node --experimental-strip-types src/ci-gate.ts --log ./data/evidence.jsonl
```

---

## 7. Day 1 Sign-Off Matrix

| Requirement | Responsible Party | Status | Verification Evidence |
| :--- | :--- | :--- | :--- |
| **Proxy Running** | DevOps / SRE | [ ] Complete | `curl -I localhost:8080/health` -> 200 |
| **Zero-Code Routing** | App Engineering | [ ] Complete | Test transaction recorded in `.jsonl` |
| **Split-Plane PII Check** | InfoSec / DPO | [ ] Complete | Confirmed zero raw PII in evidence log |
| **Cryptographic Self-Audit**| Model Risk / CRO | [ ] Complete | `witness verify` returns status OK |
| **CI/CD Gate Active** | Platform / DevOps | [ ] Complete | Workflow green on pull requests |
| **Air-Gap Verification** | Lead Auditor | [ ] Complete | Independent verification via `index.html` |
