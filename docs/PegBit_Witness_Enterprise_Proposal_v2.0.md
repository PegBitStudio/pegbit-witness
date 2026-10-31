# COMMERCIAL & TECHNICAL PROPOSAL

## PegBit Witness™: The Cryptographic Evidence & Non-Repudiation Layer for Enterprise AI

**Document Reference:** PBW-PROP-2026-V2.0  
**Confidentiality:** Enterprise Client Confidential / Proprietary  
**Prepared By:** PegBit Technologies Ltd.  
**Target Stakeholders:** Chief Risk Officer (CRO), Chief Information Security Officer (CISO), General Counsel, VP of Enterprise Architecture  

---

### Executive Summary

As enterprises transition from experimental generative AI to autonomous, agentic workflows (credit adjudication, claims processing, medical summarization, algorithmic trade reconciliation, and automated customer interaction), **the legal and regulatory exposure shifts from model accuracy to non-repudiation and chain of custody.**

Today, enterprises rely on internal logging frameworks (APM, Datadog, Elasticsearch, CloudWatch) to track AI behavior. **In an investigation, regulatory enforcement action, or civil lawsuit, mutable application logs are legally insufficient.** Any system where an internal system administrator or database engineer can alter, drop, or re-order log entries fails the threshold of independent legal evidence.

**PegBit Witness™** provides a zero-friction, cryptographic evidence layer that sits beside any AI deployment—whether running OpenAI, Anthropic, Google, Azure, open-source LLMs, or proprietary in-house agents. 

Witness continuously seals every prompt, completion, citation, confidence score, and autonomous agent action into an append-only, tamper-evident SHA-256 cryptographic chain, anchored to public **RFC 3161 Timestamp Authorities**.

* **Zero Data Plane Exposure:** Operates on a split-plane architecture. Proprietary customer PII and enterprise secrets remain within the client’s private cloud under Customer-Managed Encryption Keys (CMEK); only canonical hashes, sequence tokens, and cryptographic proofs are recorded.
* **Zero-Code Ingestion:** Deployable via an inline gateway (change one base URL) or native Python/TypeScript SDKs. Fail-closed mode for regulated workloads: an action that cannot be recorded does not run.
* **Detect and Block, Not Just Record:** Scans everything an agent reads for prompt injection, decides every tool call against the agent's policy before it runs, requires human approval for sensitive actions after untrusted input, plants decoy credentials, and freezes compromised agents. Every decision is sealed as evidence.
* **Works With Your Security Stack:** Alerts to Slack, Microsoft Teams, Splunk (HEC), and any SIEM that takes CEF over syslog, including Microsoft Sentinel and QRadar.
* **Third-Party Verifiable:** Enables internal audit teams, external auditors, and regulators to verify complete chain integrity offline without requiring ongoing connectivity to PegBit servers.

---

### 1. The Regulatory & Legal Impetus

Enterprises deploying AI without cryptographic evidence face acute statutory and fiduciary liabilities:

| Regulatory Framework | Core Legal Requirement | Exposure Under Standard Logs |
|---|---|---|
| **EU AI Act (Articles 12 & 19)** | High-risk AI systems must automatically log events over their lifetime to ensure traceability of outputs and post-market compliance. | Mutable database logs fail the requirement for independent technical traceability. |
| **SEC Rule 17a-4 / FINRA 4511** | Books, records, and algorithmic decision pathways must be stored in Write-Once-Read-Many (WORM) unalterable formats. | Cloud APM / relational databases allow schema modifications and record truncation by root admins. |
| **HIPAA & HITECH Act** | Strict audit trails recording every access, transmission, or autonomous modification of Protected Health Information (PHI). | Lack of cryptographic non-repudiation makes it impossible to prove an agent was not manipulated. |
| **Federal Rules of Evidence (FRE 902(13)/(14))** | Self-authenticating electronic evidence requires certification by a qualified person and verifiable cryptographic hash check. | Unsealed text logs require extensive and disputable digital forensics in litigation. |

---

### 2. Technical Architecture & Non-Repudiation Model

PegBit Witness establishes a mathematically unalterable chain-of-custody through four architectural pillars:

```
+-----------------------------------------------------------------------------------+
|                              ENTERPRISE VPC / ENVIRONMENT                         |
|                                                                                   |
|  +--------------------+                                                           |
|  | Enterprise Agent / |                                                           |
|  | Internal System    |                                                           |
|  +---------+----------+                                                           |
|            |                                                                      |
|            | 1. AI API Call                                                       |
|            v                                                                      |
|  +--------------------+        2. Async Hash & Proofs     +--------------------+  |
|  | PegBit Ingestion   |---------------------------------->| Witness Proof Core |  |
|  | Proxy / SDK        |                                   | (Cryptographic     |  |
|  +---------+----------+                                   |  Sealing Engine)   |  |
|            |                                              +---------+----------+  |
|            | 3. Raw Payload (Encrypted CMEK)                        |             |
|            v                                                        | 4. Seal     |
|  +--------------------+                                             v             |
|  | Customer S3 / GCS  |                                   +--------------------+  |
|  | (Data Plane Vault) |                                   | Immutable Evidence |  |
|  +--------------------+                                   | Store (SHA-256)    |  |
|                                                           +---------+----------+  |
+---------------------------------------------------------------------|-------------+
                                                                      | 5. Periodic
                                                                      |    Merkle Root
                                                                      v
                                                            +--------------------+
                                                            | External RFC 3161  |
                                                            | Timestamp Authority|
                                                            | (DigiCert / Sectigo|
                                                            +--------------------+
```

#### A. Zero-Knowledge Split-Plane Model
1. **Data Plane (Remains with Customer):** Raw text, PII, embeddings, and trade secrets are never sent to PegBit Witness in plaintext. Payloads are encrypted using Customer-Managed Keys (CMEK) and stored directly in the enterprise's private Object Store.
2. **Proof Plane (Sealed by Witness):** Witness ingests the metadata:
   $$\text{Block Hash}_n = \text{SHA-256}\Big(\text{Canonical}(\text{Metadata}_n) \;\|\; \text{PayloadHash}_n \;\|\; \text{PrevHash}_{n-1}\Big)$$
   Where $\text{Canonical}()$ enforces deterministic RFC 8785 JSON key-ordering. If any party alters a single character in the customer's vault, the payload hash decouples from the immutable chain.

#### B. Anti-Truncation via RFC 3161 Merkle Anchoring
* While internal hash chaining guarantees that no historical record can be modified or re-ordered, it leaves the "tail-truncation" vector open (i.e., a rogue administrator deleting the most recent 100 blocks).
* PegBit Witness aggregates consecutive blocks into an hourly Merkle Tree.
* The Merkle Root is submitted to a globally trusted, external **RFC 3161 Timestamp Authority (TSA)** signed by a FIPS 140-2 Level 3 Hardware Security Module.
* **Result:** Rolling back, truncating or rebuilding the audit log no longer matches the publicly timestamped Merkle roots, so the change is detected. Receipts are themselves chained, so a deleted receipt is detected too.

#### C. Fail-Safe, High-Throughput Proxy & SDKs
* **Latency Overhead:** < 2 milliseconds added to streaming completions.
* **Fail-Open Policy:** If an internal network partition or logging queue saturation occurs, the enterprise system continues operating without downtime; buffered events are replayed with verifiable out-of-order sequence flags.

---

### 3. The Enterprise Product Ladder

PegBit Witness provides a progressive adoption model that starts with low-friction compliance recording and expands into active governance:

```
[Rung 5: Witness Sovereign]  -> Fully Air-Gapped / BYOC Single-Tenant Deployment
[Rung 4: Witness Route]      -> Policy Enforcement, Dynamic Fallback & Cost Gateways
[Rung 3: Witness Ground]     -> Deterministic Citation Validation & Hallucination Filters
[Rung 2: Witness Assured]    -> Regression Test Suites Generated from Historical Traffic
[Rung 1: Witness Record]     -> Tamper-Evident Evidence Logging & Auditor Dashboard (WEDGE)
```

1. **Rung 1: Witness Record (Immediate Pilot Target)**
   * Drop-in installation of the Evidence Layer.
   * Continuous cryptographic sealing across all OpenAI, Anthropic, Google, and internal models.
   * Single-pane Auditor Dashboard for compliance reviews.
   * Single-click generation of offline verification packs for external regulators.

2. **Rung 2: Witness Assured**
   * Automatically extracts non-PII query distributions from the audit trail to synthesize continuous evaluation test sets.
   * Evaluates new model releases or prompt modifications against real-world enterprise edge cases before production rollout.

3. **Rung 3: Witness Ground**
   * Real-time verification of model output against authorized corporate knowledge bases.
   * Automatic quarantine and flagging of answers lacking citation integrity.

4. **Rung 4: Witness Route**
   * Multi-model routing engine balancing latency, cost, and legal compliance jurisdiction (e.g., routing sensitive EU customer queries strictly to EU-sovereign models).

5. **Rung 5: Witness Sovereign**
   * Air-gapped, zero-egress deployment within enterprise Azure Government, AWS GovCloud, or on-premise Kubernetes environments.

---

### 4. Auditor Experience & Independent Verification

Witness eliminates the friction of audit cycles. Compliance officers do not need to grant external auditors access to internal databases.

```
                    INDEPENDENT OFFLINE VERIFIER
   +-------------------------------------------------------------+
   | Evidence Bundle: audit-2026-Q3-corp-finance.json.gz         |
   |                                                             |
   | [Step 1] Genesis Hash Verification .................... OK  |
   | [Step 2] Sequential SHA-256 Hash Continuity (1.4M events) OK |
   | [Step 3] Canonical Field Encoding Validation ......... OK  |
   | [Step 4] RFC 3161 TSA Public Signature Check ......... OK  |
   |                                                             |
   | RESULT: VERIFICATION SUCCESSFUL (100% UNBROKEN CHAIN)       |
   | Timestamp Authority: DigiCert Global Root CA                |
   | Period Covered: 2026-07-01 00:00:00Z to 2026-09-30 23:59:59Z|
   +-------------------------------------------------------------+
```

* **Client-Side Verification Utility:** A standalone, open-source HTML/WebAssembly binary that executes entirely locally in the auditor's browser without network calls.
* **Legal Export Bundle:** Includes JSON-LD structured metadata, cryptographic signatures, TSA certificates, and a human-readable PDF executive summary suitable for board audit committees.

---

### 5. Implementation Roadmap (30-Day Pilot Engagement)

Our 30-day proof of concept is engineered for zero disruption to your existing engineering sprints:

* **Week 1: Gateway Configuration & Tenant Provisioning**
  * Deploy the Witness Reverse Proxy into staging or non-production VPC.
  * Configure routing for one high-priority AI application (e.g., internal policy assistant or automated customer agent).
  * Establish customer-controlled KMS keys and storage endpoints.
* **Week 2: Verification & Sealing Validation**
  * Execute 100,000 synthetic and production test transactions.
  * Conduct intentional tamper-injection tests (simulating database corruption or malicious admin modification) to verify automated alerting and chain failure alerts.
* **Week 3: Compliance & Risk Dashboard Activation**
  * Onboard the internal Risk & Compliance team to the Witness Auditor Dashboard.
  * Configure custom regulatory alert rules (e.g., flagging ungrounded answers, prompt leakage attempts, or model refusals).
* **Week 4: Executive Review & Formal Audit Pack Delivery**
  * Generate the first monthly Cryptographic Evidence Pack.
  * Deliver the formal compliance report to the CRO / CISO demonstrating full regulatory alignment with EU AI Act Art. 12 and SEC/FINRA evidentiary standards.

---

### 6. Commercial Terms & Subscription Tiers

| Feature / Capability | Pilot Tier (30 Days) | Enterprise Production | Sovereign Enterprise |
|---|---|---|---|
| **Target Audience** | Verification Sandbox | Enterprise Business Units | Bank / Healthcare / Defense |
| **Monthly Event Volume** | Up to 1,000,000 events | Up to 25,000,000 events | Custom (Unlimited) |
| **Deployment Model** | Dedicated Multi-Tenant | Single-Tenant Dedicated Cloud | BYOC / Air-Gapped On-Prem |
| **Ingestion Latency** | Measured and agreed during the pilot | Contractual SLA set from pilot measurements | Contractual SLA set from pilot measurements |
| **Cryptographic Anchoring** | RFC 3161 TSA (configurable interval) | RFC 3161 TSA (configurable interval) | RFC 3161 TSA + customer HSM signing (roadmap) |
| **Data Plane Storage** | Customer S3/GCS or Managed | Customer S3/GCS (CMEK) | Local Isolated Block Storage |
| **Auditor Screen & Export** | Included | Included + SIEM alerts | Included + SIEM alerts |
| **Support SLA** | Business Hours (Email) | 99.99% Uptime / 24x7 P1 SLA | Dedicated Enterprise Architect |
| **Commercial Investment** | **\$15,000** (Flat Pilot Fee) | **\$6,500 / month** (Annual) | **Custom Enterprise Agreement** |

*Note: 100% of the Pilot Fee is credited toward an annual Enterprise Production agreement upon successful conversion.*

---

### 7. Governance, Security & Liability Warranties

1. **Non-Intrusive Access:** PegBit personnel will never request, hold, or have access to enterprise production databases, employee credentials, or unencrypted customer chat histories.
2. **Security Assurance Roadmap:** SOC 2 Type I is planned within six months and Type II within twelve, with an independent penetration test before general availability. Until then, pilots run entirely inside the client's environment so no client data reaches PegBit.
3. **Intellectual Property Guarantee:** All evidence chains, cryptographic roots, metadata schemas, and generated test sets remain the 100% exclusive property of the client.
4. **Export Portability:** If the enterprise discontinues service at any point, the entire historical evidence repository can be exported in open, non-proprietary JSON/CBOR standards alongside independent verification binaries.

---

### 8. Authorization & Engagement Sign-Off

To authorize the 30-Day PegBit Witness Pilot Engagement under the terms outlined herein, please execute below:

**For the Client:**  
Organization Name: __________________________________________________  
Authorized Signature: _______________________________________________  
Printed Name: ______________________________________________________  
Title: _____________________________________________________________  
Date: ______________________________________________________________  

**For PegBit Technologies Ltd.:**  
Authorized Signature: _______________________________________________  
Printed Name: ______________________________________________________  
Title: Managing Director, Enterprise Infrastructure  
Date: ______________________________________________________________  
