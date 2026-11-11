# PegBit Witness™ — 2-Minute Product Walkthrough Script
**Target Duration:** 120 seconds (~280–285 words spoken at natural 140 WPM pace)  
**Presenter:** Oluwadamilola Oladunni (Founder & Lead Architect, PegBit Technologies LTD)  
**Voice ID:** `bFzBxLAM2LzZ1gVNUpRU` (Dami's cloned voice)  
**Tone:** Authoritative, calm, technical, and grounded in human agency and verifiable compliance.

---

### [00:00 – 00:20] The Problem: Autonomous Agents & The Black Box
*"Today, autonomous AI agents are moving money, modifying infrastructure, and executing enterprise tool calls with zero human in the loop.*

*When an agent misbehaves or leaks sensitive data, the evidence is buried inside opaque, mutable database logs. Anyone with root access can edit the database, leaving compliance officers and auditors with no verifiable proof of what actually happened."*

---

### [00:20 – 00:50] The Solution: PegBit Witness & Split-Plane Architecture
*"At PegBit Technologies, we built PegBit Witness—a fail-closed governance, containment, and cryptographic evidence layer for AI agents.*

*Witness operates on a split-plane architecture. Your raw prompts, documents, and sensitive payloads never leave your local VPC or environment. Witness sits beside your agents, intercepting every tool call before execution and anchoring its cryptographic fingerprint into a tamper-evident SHA-256 Merkle chain."*

---

### [00:50 – 01:25] Live Demonstration: Rogue Agent Containment
*(Visual cue: Operator clicks 'Simulate Rogue Breakout' in the Witness Console)*

*"Here in the Witness Console, watch what happens when an agent exhibits autonomous defense evasion—attempting to exfiltrate system credentials via curl.*

*Witness catches it instantly. It evaluates the call against MITRE ATLAS and OWASP standards, blocks execution before the socket ever opens, and engages a 1-click SOAR kill-switch that arrests the agent immediately. The event is permanently sealed with an RFC 3161 timestamp and an unalterable SHA-256 Merkle proof."*

---

### [01:25 – 01:50] Independent Zero-Trust Verification & Audit Readiness
*(Visual cue: Loading evidence certificate into the offline Verifier)*

*"Best of all, you don't have to trust us or our servers. An external auditor can take our open-source, client-side verifier and drop the cryptographic certificate into any browser—completely offline.*

*If a single byte or timestamp was altered after the fact, the mathematical chain breaks visibly in red. This delivers true, audit-ready compliance under EU AI Act Articles 12 and 19, and ISO/IEC 42001."*

---

### [01:50 – 02:00] Closing & Call to Action (Mission & Open Standard)
*"Witness is operational in staging today, built for true data sovereignty and human agency. Visit witness.pegbitstudio.com to test the interactive console, and join us in establishing the open standard for independent AI accountability."*
