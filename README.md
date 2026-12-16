# PegBit Witness™

**The tamper-evident evidence and control layer for enterprise AI.**

> *"Can you show me what your AI has been doing, and prove that nobody edited that?"*

PegBit Witness sits beside any enterprise AI deployment—whether built on OpenAI, Anthropic, Google, open-source models, or custom autonomous agents—to maintain a tamper-evident, cryptographically sealed record of every prompt, completion, tool call, and decision.

> **Open source.** PegBit Witness is a PegBit Studio product, released under the [Apache License 2.0](LICENSE). Free to use, modify and share. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

### Quick start

```bash
git clone https://github.com/PegBitStudio/pegbit-witness.git
cd pegbit-witness
npm install
npm test            # run the test suite
npm run build       # build the static site
```

Run the demo and see the sections below for the server, policy files, Python SDK and the offline verifier. Put your own keys in a local `.env` file (never commit it; it is git-ignored). Copy `deploy/hosting/.env.example` as a starting point.

## License

Apache-2.0. Copyright 2026 PegBit Technologies LTD (PegBit Studio). See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

---

## 1. Why PegBit Witness Exists

1. **AI Accountability is Legal, Not Just Technical:** Regulated industries (financial services, healthcare, defense, insurance, legal) cannot rely on mutable database logs. If an admin or database engineer can modify a log entry, it is hard to rely on as evidence.
2. **Split-Plane Privacy:** Witness runs inside the client's environment, so the evidence stays with the client. Only hashes (Merkle roots) go to a public timestamp authority.
3. **Anti-Truncation via RFC 3161 Merkle Anchoring:** Continuous SHA-256 chains are batched into Merkle trees and notarized by a public RFC 3161 Timestamp Authority (tested against DigiCert's public TSA; a local mock is used for offline development).
4. **Independent Offline Verifiability:** Auditors and regulators can verify evidence bundles offline in a browser, without relying on PegBit servers.
5. **AI Audit Readiness:** Keeps an inventory of AI systems and owners and flags evidence gaps against control-objective templates (ISO/IEC 42001, NIST AI RMF). It supports your own assessment; it does not certify compliance.

---

## 2. The Five-Rung Product Ladder

| Rung | Product Tier | Purpose | Status |
|---|---|---|---|
| **1. Record** | **Witness Record** | Sealed account of what the AI did, plus injection detection, tool-call blocking, human approval, kill switch and SIEM alerts | **Built — pilot ready** |
| **2. Test** | **Witness Assured** | Build a test suite from real traffic and score AI drift/hallucinations | **Prototype** |
| **3. Ground** | **Witness Ground** | Inject deterministic citations & verified knowledge for weak areas | **Prototype** |
| **4. Route** | **Witness Route** | Model routing, fallback, and cost/latency balancing | **Prototype** |
| **5. Contain** | **Witness Sovereign** | Fully isolated BYOC (Bring Your Own Cloud) inside enterprise walls | **Deployment templates only** |

---

## 3. Directory Layout

```
.
├── src/
│   ├── contract.ts            # Canonical domain models (ISO 42001, NIST AI RMF, Split-Plane)
│   ├── audit.ts               # Hardened SHA-256 sealing engine & RFC 8785 canonicalizer
│   ├── merkle.ts              # RFC 6962 Merkle tree batching & inclusion proof engine
│   ├── verifier.ts            # Independent offline verifier engine & streaming log auditor
│   ├── readiness.ts           # AI Audit Readiness Service (.kiro requirements)
│   ├── client.ts              # TypeScript/Node.js drop-in client wrapper
│   ├── guard.ts               # Detection & enforcement: injection scan, tool-call policy, decoys, kill switch,
│   │                          #   rogue-agent containment (self-modification, evidence tampering, spawn
│   │                          #   control, rate/session limits, expiry, behaviour baseline, auto-freeze)
│   ├── server.ts              # Witness server: dashboard, tool gateway, model gateway, approvals, auto-anchoring
│   ├── alerts.ts              # Alerts to Slack, Teams, Splunk HEC, CEF/syslog (Sentinel, QRadar), webhooks
│   ├── proxy.ts               # Model gateway (fail-open streaming, or fail-closed + guarded)
│   ├── storage.ts             # Append-only durable JSONL storage sink (fdatasync + mutex)
│   ├── anchor.ts              # RFC 3161 Timestamping & Ed25519 digital signatures (supports FRE 902(13) review)
│   ├── assured.ts             # Rung 2: Witness Assured (Traffic synthesis & drift scoring)
│   ├── ground.ts              # Rung 3: Witness Ground (Deterministic citation verification)
│   ├── route.ts               # Rung 4: Witness Route (Policy routing, failover, GDPR data residency)
│   ├── ci-gate.ts             # CI/CD AI Safety & Compliance Gate CLI ('witness-gate')
│   ├── cli.ts                 # Enterprise Command Line Interface ('witness')
│   ├── integrations/          # Native framework connectors
│   │   ├── openai.ts          # Drop-in wrapOpenAI proxy wrapper (JSON & SSE streaming)
│   │   └── langchain.ts       # WitnessLangChainCallback handler
│   └── index.ts               # Master library exports
├── python/
│   ├── pegbit_witness/        # Native Python SDK (LangChain, LlamaIndex, CrewAI)
│   │   ├── canonical.py       # Deterministic Python canonicalizer (cross-language parity)
│   │   ├── audit.py           # Python SHA-256 sealing & chain verification
│   │   ├── client.py          # Python WitnessClient & @witness.trace decorator
│   │   └── integrations/      # Python OpenAI & LangChain drop-ins
│   │       ├── openai.py      # wrap_openai client wrapper
│   │       └── langchain.py   # WitnessLangChainCallbackHandler
│   └── pyproject.toml         # Python package metadata
├── deploy/
│   ├── Dockerfile             # Multi-stage enterprise container
│   ├── docker-compose.yml     # Self-hosted proxy & storage stack
│   └── k8s/                   # Kubernetes deployment & ConfigMap
├── .github/workflows/
│   └── witness-compliance-gate.yml # Automated CI/CD compliance gate
├── console/                   # Witness Console: live operations UI served by the Witness server
├── apps/
│   ├── auditor-verifier/      # Air-gapped, zero-dependency offline auditor verification tool
│   └── cro-dashboard/         # Executive CRO & compliance governance dashboard
├── examples/
│   ├── enterprise_demo.ts     # End-to-end commercial banking lifecycle simulation
│   └── tamper_demo.ts         # Real-time tamper detection drill
└── docs/
    ├── PegBit_Witness_Executive_One_Pager.html     # Institutional executive fact sheet
    ├── PegBit_Witness_Outreach_Sequence.md        # Banking, Healthcare & Insurance sales outbound
    ├── PegBit_Witness_Day1_Onboarding_Checklist.md # Enterprise DevOps onboarding guide
    ├── PegBit_Witness_Enterprise_Proposal_v2.0.md  # Commercial client proposal
    ├── PegBit_Witness_Enterprise_Proposal_v2.0.html# Client presentation proposal
    └── PegBit_Witness_Strategy_v1.0.md             # Internal positioning strategy
```

---

## 3. Quickstart & Usage

### Live security demo (detection, blocking, kill switch, DigiCert anchoring)
```bash
npm run demo:server -- --scripted --fresh   # terminal 1, then open http://localhost:3001 (Witness Console)
npm run demo:agent -- normal                # terminal 2
npm run demo:agent -- attack
npm run demo:tamper -- --rebuild
```
See [docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md) for the full script.

### One-command deployment (Docker)
```bash
docker compose -f deploy/docker-compose.yml up -d --build
```
Dashboard and API on http://localhost:3001; point agents' model base URL at http://localhost:8080. Set `WITNESS_API_KEY` and alert variables (`WITNESS_SLACK_WEBHOOK`, `WITNESS_TEAMS_WEBHOOK`, `WITNESS_SPLUNK_HEC_URL`/`_TOKEN`, `WITNESS_SYSLOG`) in the environment. Without Docker: `npm run build && npm run serve:witness -- --policy ./policy.json --proxy-port 8080`.

### Hosted, several customers, HTTPS
`deploy/hosting/` runs Witness behind Caddy (automatic TLS) with one workspace per customer or team, each with its own key, evidence and model gateway: `witness serve --config workspaces.json`. Guide: [docs/HOSTING.md](docs/HOSTING.md). Marketplace listing drafts: [docs/MARKETPLACE_LISTING.md](docs/MARKETPLACE_LISTING.md).

### Enterprise features
- **Policy editing in the console** (Policy & integrations → Edit policy). Each change needs a name and a reason, applies live, is kept as a hash-chained version and is sealed in the evidence.
- **Auditor report (PDF)** from Evidence & integrity, or `GET /api/report.pdf?from=&to=`.
- **Models:** OpenAI, Anthropic and Gemini request formats through the gateway (API keys in URLs are redacted from evidence).
- **Other AI products' audit logs:** `witness import export.csv --source chatgpt-enterprise` seals vendor exports (JSON, JSON Lines, CSV), marked as not seen or controlled by Witness.
- **Large evidence:** indexed store; the console loads the latest 5,000 entries and pages back with "Load older".
- **Injection detection:** keyword rules plus a trained detector (`scripts/train-detector.ts`). On 25 hand-written attacks it never saw, the rules alone catch 8% and rules plus detector 68%, with no false alarms on 28 normal texts, including agent rule books. The taint controls cover what detection misses: after reading outside content, sensitive actions need approval or are blocked.
- **Watch-only mode:** set `"mode": "watch"` in the policy to record what Witness would block or hold without stopping agents, for a safe first week. A manual freeze still works.
- **Keys by role:** `agent` (gateway only), `auditor` (read), `approver` (approve and freeze), `operator` (everything in its workspace). Agents never hold a key that can approve their own actions. Single server: `WITNESS_AGENT_KEYS`, `WITNESS_AUDITOR_KEYS`, `WITNESS_APPROVER_KEYS`, `WITNESS_OPERATOR_KEYS` (`name:key`, comma-separated); several workspaces: `keys` in `workspaces.json`.
- **Optional AI second opinion:** `WITNESS_SECOND_OPINION=anthropic` with `ANTHROPIC_API_KEY` asks Claude about outside content the local checks passed. It can only add suspicion, never clear it, and sends that content to Anthropic, so it is off by default.

### AI coding assistants (Claude Code, Gemini CLI, Kiro CLI)
One hook script lets Witness approve or block every command, edit and web fetch these assistants make, using their own hook features. Setup, policy template and per-tool settings: [docs/CODING_AGENTS.md](docs/CODING_AGENTS.md).

### Python agents
```python
from pegbit_witness import WitnessGuardClient, WitnessBlocked

guard = WitnessGuardClient("http://localhost:3001", agent_id="claims-bot", api_key="...")

@guard.tool("send_email")
def send_email(to: str, subject: str, body: str) -> str: ...

guard.ingest(fetched_page, source="web", origin=url)   # scanned for prompt injection
send_email(to="team@bank.example", subject="Summary", body="...")  # decided by Witness first
```

### A. One-Click Interactive Enterprise Demonstration
Experience an end-to-end commercial underwriting pipeline, live cryptographic sealing, RFC 3161 Merkle notarization, and an adversarial database tampering attack drill in real time:
```bash
npm run demo:live
```

### B. Zero-Code Reverse Proxy Gateway
Redirect your application's `baseURL` to the Witness proxy:
```bash
# Start the proxy listening on port 8080 and forwarding to OpenAI
node --experimental-strip-types src/cli.ts proxy --port 8080 --upstream https://api.openai.com --store ./data/audit.jsonl
```

### C. TypeScript / Node.js SDK
```typescript
import { WitnessClient, FileAppendSink } from "@pegbit/witness";

const sink = new FileAppendSink({ filePath: "./data/evidence.jsonl" });
const witness = new WitnessClient({
  sink,
  tenantId: "bank_corp",
  systemId: "sys_underwriter_v1",
});

const result = await witness.execute(
  {
    operation: "credit_decision",
    provider: "openai",
    model: "gpt-4o",
    input: { applicantId: "A102", requestedAmount: 250000 },
  },
  async () => {
    // Your LLM or agent call here
    return await openai.chat.completions.create({ ... });
  }
);
```

### D. Python SDK
```python
from pegbit_witness import WitnessClient, FileAppendSink

sink = FileAppendSink("./data/evidence.jsonl")
witness = WitnessClient(sink=sink, tenant_id="bank_corp")

@witness.trace(operation="credit_decision", provider="anthropic", model="claude-3-5-sonnet")
def evaluate_loan(applicant_id: str, amount: float):
    # Your agent code here
    return {"decision": "APPROVED", "rate": "6.8%"}
```

### E. Audit, Verify & Export Reports via CLI
```bash
# Verify the chain AND its timestamp receipts (anchors.jsonl must sit beside it; see docs/EVIDENCE_EXPORT.md)
node --experimental-strip-types src/cli.ts verify ./data/evidence.jsonl

# One file with the evidence and its receipts, for an auditor
node --experimental-strip-types src/cli.ts export-bundle ./data/evidence.jsonl --out evidence-bundle.json
node --experimental-strip-types src/cli.ts verify evidence-bundle.json

# Anchor batch to external RFC 3161 Timestamp Authority
node --experimental-strip-types src/cli.ts anchor ./data/evidence.jsonl --batch q4_fintech_01

# Generate a printable evidence report to support audit and legal review
node --experimental-strip-types src/cli.ts export-report ./data/evidence.jsonl --out ./reports/compliance.html
```

---

## 4. Testing

Run all unit, integration, and cross-language tests:
```bash
npm run test:all
```
* **TypeScript:** 56 tests across 18 test suites (Node.js 24 native test runner).
* **Python:** 6 tests covering cross-language JCS hash parity, sealing, and decorators (Python 3.12+).
* **CI/CD Compliance Gate:** `npm run gate` validates cryptographic continuity and drift limits.
* **Audit Package Generator:** `npm run report` exports a printable evidence report with a draft custodian declaration for a qualified person to review.
* **Result:** 100% passing in < 600ms.

---

## 5. Visual Auditor Tools

* **Offline Air-Gapped Verifier:** Open [`apps/auditor-verifier/index.html`](apps/auditor-verifier/index.html) in any browser to drag-and-drop evidence bundles and verify SHA-256 hashes completely offline.
* **Executive CRO Dashboard:** Open [`apps/cro-dashboard/index.html`](apps/cro-dashboard/index.html) to view live system inventories, ISO 42001 readiness scores, and active evidence gaps.

---

*PegBit Witness™ — A PegBit Technologies venture. Engineered for enterprise risk officers, regulators, and judges.*
