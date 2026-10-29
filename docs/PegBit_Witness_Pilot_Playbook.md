# PegBit Witness™ — Enterprise Pilot Execution Playbook

**Document Reference:** PBW-PLAYBOOK-2026-V1.0  
**Target Roles:** Enterprise Account Executives, Solutions Architects, and Deployment Leads  
**Purpose:** Standard operating procedure for qualifying, closing, and delivering a 30-day paid executive pilot (\$15,000) for Fortune 500 banks, healthcare networks, and regulated enterprises.

---

## 1. Executive Discovery & Qualification Script

When speaking to a Chief Risk Officer (CRO), Chief Information Security Officer (CISO), or General Counsel, do not pitch features. Lead with evidentiary liability.

### The Opening Diagnostic Question:
> *"If a regulator or plaintiff’s attorney subpoenas your autonomous AI decision records tomorrow, can you show them an unalterable account of what the AI was asked, what it answered, and **mathematically prove under oath that no administrator or database engineer edited that after the fact?**"*

### The Qualification Matrix:
| If the Prospect Says... | What It Means | Your Strategic Response |
|---|---|---|
| *"Yes, our IT team logs everything in Datadog / CloudWatch / Elasticsearch."* | They confuse **engineering logs** with **legal evidence**. | *"Datadog tells your engineers why code broke. But an internal database admin with root access can edit or truncate those records. In court, mutable logs are hearsay. Witness seals every turn into an append-only SHA-256 chain backed by RFC 3161 public timestamping."* |
| *"We cannot send customer prompts or PII to third-party vendors."* | Security / compliance blocker. | *"You don't. PegBit Witness operates on a zero-trust split-plane. Your customer PII stays encrypted inside your own cloud vaults under your KMS keys. Witness only seals the canonical mathematical hashes and cryptographic proofs."* |
| *"Is this on a blockchain?"* | Web3 / crypto skepticism. | *"No. Regulators and banks reject crypto tokens. Witness uses FIPS-standard SHA-256 canonical hashing paired with RFC 3161 Hardware Security Module (HSM) timestamping—the exact PKI standard used by DigiCert, Adobe Sign, and Federal Rules of Evidence FRE 902(14)."* |
| *"Will this add latency to our live AI agents?"* | Performance sensitivity. | *"Under 2 milliseconds. The proxy passes streaming tokens directly to the client while calculating SHA-256 hashes in parallel and sealing records asynchronously. If an audit queue ever hiccups, it fails open so production traffic is never blocked."* |

---

## 2. The 15-Minute Live Technical Proof (Sales Demo Sequence)

When presenting to enterprise security and risk committees, execute this live sequence:

### Step 1: The Live Tamper-Injection Proof (3 Minutes)
Run the automated tamper demonstration:
```bash
node --experimental-strip-types examples/tamper_demo.ts
```
* **Show the audience:** 3 real loan transactions sealed with sequential SHA-256 hashes.
* **Demonstrate the attack:** Simulate a database administrator silently altering an AML sanctions rejection from `refusal` to `approved $250k`.
* **The reveal:** Run the independent verifier. The screen immediately flags:  
  `✖ TAMPERING INSTANTLY DETECTED: Content hash mismatch at block #1`.

### Step 2: The Independent Air-Gapped Verifier (4 Minutes)
1. Open [`apps/auditor-verifier/index.html`](file:///c:/DriveSync/Creative/PegBit%20Witness/apps/auditor-verifier/index.html) in Chrome or Edge.
2. Disconnect Wi-Fi to prove it is **100% air-gapped**.
3. Drag-and-drop the generated `evidence_manifest.json` file.
4. Show the green shield: **`VERIFICATION SUCCESSFUL — Cryptographic Seals Verified Unbroken via Client Web Crypto`**.
5. Explain to the CRO: *"Your external auditors from PwC, Deloitte, or the SEC can verify this on their own machines without ever needing access to our servers or your internal database."*

### Step 3: The AI Audit Readiness Dashboard (5 Minutes)
1. Open [`apps/cro-dashboard/index.html`](file:///c:/DriveSync/Creative/PegBit%20Witness/apps/cro-dashboard/index.html).
2. Show the registered AI System Inventory mapped to **ISO/IEC 42001:2023** and **NIST AI RMF**.
3. Show the **Active Evidence Gaps** alert panel (e.g., flagging unassigned owners or missing evaluation test sets).
4. Demonstrate single-click **Export Evidence Pack** for audit committees.

---

## 3. The 30-Day Pilot Statement of Work (SOW)

The standard 30-day pilot is priced at a flat **\$15,000** (100% credited toward an annual Enterprise Production agreement upon conversion).

### Timeline & Milestones:

```
[ Week 1 ]  Gateway Deployment & KMS Configuration (No Code Refactoring)
     │
[ Week 2 ]  Baseline Ingestion & Intentional Tamper-Injection Drill
     │
[ Week 3 ]  ISO 42001 Control Mapping & Evidence Gap Remediations
     │
[ Week 4 ]  Executive Board Briefing & Cryptographic Audit Pack Delivery
```

* **Week 1: Non-Intrusive Ingestion Setup**
  * Deploy the Witness Reverse Proxy container (`deploy/docker-compose.yml` or Kubernetes manifest) into the client’s staging or production VPC.
  * Point one high-priority AI agent (e.g. customer loan evaluation or claims assistant) to the gateway.
  * Connect the client's S3/GCS bucket for customer-managed encryption key (CMEK) raw storage.
* **Week 2: Verification & Tamper Drill**
  * Ingest 250,000+ live transactions.
  * Conduct an intentional, simulated database tamper drill with the client’s security team to confirm immediate alerting.
* **Week 3: Governance Mapping**
  * Onboard the client’s compliance team to the Witness Audit Readiness Service.
  * Map operational event chains to the client’s target framework (ISO/IEC 42001, ISO 23894, or EU AI Act).
  * Automatically resolve detected `Evidence_Gap` items.
* **Week 4: Final Assurance Delivery & Conversion**
  * Generate the first official monthly **Evidence Package Manifest** and RFC 3161 timestamp notarization receipt.
  * Present the executive report to the CRO, CISO, and General Counsel.
  * Execute annual enterprise contract.

---

## 4. Objection Handling Reference Guide

### Objection 1: "We are still in pilot mode with our AI; we'll worry about auditing later."
* **Response:** *"The most dangerous moment to have no audit trail is during early deployment. If an autonomous agent makes a biased credit decision or prescribes incorrect medical dosage during testing, the legal liability begins on day one. Witness installs in one afternoon and gives your risk committee the confidence to expand your AI rollout."*

### Objection 2: "Can our database administrators just run a script to recalculate the chain if they edit a record?"
* **Response:** *"That is why Witness batches Merkle roots hourly into an external **RFC 3161 Timestamp Authority** (such as DigiCert or Sectigo). Even if a rogue admin with root privileges alters the internal database and re-hashes all local records, the Merkle root will not match the immutable, cryptographically signed X.509 public timestamp token. Alteration is mathematically impossible to conceal."*

### Objection 3: "Why not just use Amazon S3 Object Lock (WORM storage)?"
* **Response:** *"S3 Object Lock protects files from deletion, but it has zero understanding of AI semantics. It doesn't know what a prompt, a completion, a tool call, or a citation is. It doesn't map to ISO 42001, it doesn't measure refusal drift, and it doesn't give an auditor a single-click verification report. Witness provides the complete semantic and compliance layer on top of your storage."*
