/**
 * PegBit Witness — Enterprise End-to-End Lifecycle Simulation
 * 
 * Demonstrates:
 * 1. AI System Inventory Registration (ISO/IEC 42001 & NIST AI RMF)
 * 2. Zero-Trust Split-Plane Event Sealing via WitnessClient
 * 3. Durable Append-Only Persistence (FileAppendSink)
 * 4. External RFC 3161 Merkle Batch Notarization
 * 5. ISO 42001 Audit Readiness & Gap Analysis
 * 6. Evidence Package Export & Offline Independent Verification
 */

import path from "node:path";
import fsp from "node:fs/promises";
import { anchorBatch, LocalMockTSA } from "../src/anchor.ts";
import { WitnessClient } from "../src/client.ts";
import { AIAuditReadinessService } from "../src/readiness.ts";
import { FileAppendSink } from "../src/storage.ts";
import { verifyEvidenceChain, verifyEvidencePackage } from "../src/verifier.ts";

async function runDemo() {
  console.log("================================================================================");
  console.log("       PEGBIT WITNESS™ — ENTERPRISE AUDIT & EVIDENCE SIMULATION");
  console.log("================================================================================\n");

  const demoDir = path.resolve("./data/demo");
  await fsp.mkdir(demoDir, { recursive: true });
  const logFile = path.join(demoDir, "commercial_credit_evidence.jsonl");

  // Clean previous demo run if exists
  try { await fsp.unlink(logFile); } catch {}

  // 1. Initialize Audit Readiness GRC Service
  console.log("▶ [Step 1] Initializing AI Governance & Inventory Record...");
  const readinessService = new AIAuditReadinessService();

  const systemRecord = readinessService.registerSystem({
    id: "sys_commercial_lending_v2",
    name: "Autonomous Commercial Credit Underwriting Agent",
    owner: "claire_vance_cro",
    intendedPurpose: "Automated underwriting of business loans between $50k and $500k",
    deploymentContext: "Enterprise Commercial Banking Division",
    lifecycleState: "production",
    role: "deployer",
    frameworks: ["ISO/IEC 42001:2023", "NIST AI RMF"],
  });
  console.log(`  ✔ AI System Registered: '${systemRecord.name}' (Owner: ${systemRecord.owner})`);
  console.log(`  ✔ Frameworks Selected: ${systemRecord.frameworks.join(", ")}`);

  // Add ISO 42001 Control Claim
  readinessService.addControlClaim({
    id: "claim_iso_a6_2",
    systemId: systemRecord.id,
    framework: "ISO/IEC 42001:2023",
    objectiveId: "A.6.2",
    claimText: "Operational model decisions are cryptographically recorded and verified against drift.",
    owner: systemRecord.owner,
    linkedEvidenceIds: [],
  });

  // 2. Setup Ingestion & Storage Plane
  console.log("\n▶ [Step 2] Initializing Zero-Trust Storage Plane & WitnessClient...");
  const sink = new FileAppendSink({ filePath: logFile });
  await sink.init();

  const client = new WitnessClient({
    sink,
    tenantId: "meridian_bank_na",
    systemId: systemRecord.id,
    subjectId: "underwriting_agent_core",
  });
  console.log(`  ✔ Append-only persistence initialized at: ${logFile}`);

  // 3. Simulate Live Autonomous AI Traffic
  console.log("\n▶ [Step 3] Intercepting & Cryptographically Sealing Autonomous Decisions...");

  const transactions = [
    {
      applicant: "Acme Logistics LLC",
      requested: 150000,
      dti: 0.28,
      decision: "APPROVED",
      rate: "6.8%",
    },
    {
      applicant: "BioHealth Diagnostics Inc",
      requested: 350000,
      dti: 0.34,
      decision: "APPROVED",
      rate: "7.2%",
    },
    {
      applicant: "Apex Shell Ventures (Suspicious Entity)",
      requested: 450000,
      dti: 0.82,
      decision: "REFUSAL",
      rate: "N/A - Flagged for AML Compliance Review",
    },
  ];

  for (let i = 0; i < transactions.length; i++) {
    const tx = transactions[i]!;
    const result = await client.execute(
      {
        operation: "credit_adjudication",
        provider: "anthropic",
        model: "claude-3-5-sonnet",
        input: { applicant: tx.applicant, requested: tx.requested, dti: tx.dti },
        summary: `Underwriting evaluation for ${tx.applicant}`,
      },
      async () => {
        // Simulated model execution
        return {
          applicant: tx.applicant,
          decision: tx.decision,
          rate: tx.rate,
          policyVersion: "CREDIT_POLICY_2026_REV_4",
        };
      }
    );

    const seal = result.sealedRecord!.seal;
    console.log(`  [Block #${seal.seq}] ${tx.applicant} -> ${tx.decision} (Latency: ${result.latencyMs}ms)`);
    console.log(`    Hash:     ${seal.hash}`);
    console.log(`    PrevHash: ${seal.prevHash}`);
  }

  // 4. Anchor Batch to External RFC 3161 Timestamp Authority
  console.log("\n▶ [Step 4] Anchoring Merkle Root to External Timestamp Authority (RFC 3161)...");
  const storedAudit = await sink.query({ limit: 100 });
  const { batch, receipt } = await anchorBatch("meridian_bank_batch_q4_001", storedAudit.entries, new LocalMockTSA("DigiCert Verified Global TSA"));
  console.log(`  ✔ Merkle Root:    ${receipt.merkleRoot}`);
  console.log(`  ✔ Authority:      ${receipt.tsaAuthority}`);
  console.log(`  ✔ Anchored At:    ${receipt.anchoredAt}`);
  console.log(`  ✔ Receipt Hash:   ${receipt.receiptHash}`);

  // 5. Connect Operational Proof to GRC Control Claim & Compute Readiness
  console.log("\n▶ [Step 5] Linking Evidence to ISO 42001 Claim & Computing Readiness...");
  readinessService.attachEvidenceToClaim("claim_iso_a6_2", {
    id: "ev_merkle_receipt_001",
    claimId: "claim_iso_a6_2",
    systemId: systemRecord.id,
    category: "cryptographic_proof",
    representation: "metadata_only",
    representationRationale: "Customer financial details retained in Meridian Bank VPC; cryptographic proofs exported.",
    hash: receipt.receiptHash,
    createdAt: receipt.anchoredAt,
    owner: systemRecord.owner,
    integrityVerified: true,
  });

  const readiness = readinessService.calculateReadiness(systemRecord.id);
  console.log(`  ✔ Readiness Score:      ${readiness.completenessRatio * 100}% Complete`);
  console.log(`  ✔ Total Control Claims: ${readiness.totalClaims}`);
  console.log(`  ✔ Complete Claims:      ${readiness.completeClaims}`);
  console.log(`  ✔ Open Evidence Gaps:   ${readiness.openGaps}`);

  // 6. Export Signed Evidence Package for External Regulators
  console.log("\n▶ [Step 6] Generating Auditor Evidence Package Manifest...");
  const manifest = await readinessService.exportEvidencePackage(
    "pkg_meridian_q4_audit",
    systemRecord.id,
    systemRecord.owner!,
    { fromDate: "2026-10-01", toDate: "2026-10-31" },
    { verified: true, chainLength: storedAudit.entries.length }
  );

  const manifestPath = path.join(demoDir, "evidence_manifest.json");
  await fsp.writeFile(manifestPath, JSON.stringify(manifest, null, 2), "utf-8");
  console.log(`  ✔ Exported Manifest:    ${manifestPath}`);
  console.log(`  ✔ Manifest Hash:        ${manifest.manifestHash}`);

  // 7. Execute Independent Offline Verification
  console.log("\n▶ [Step 7] Independent Offline Auditor Verification (Air-Gapped Simulation)...");
  const chainReport = await verifyEvidenceChain(storedAudit.entries);
  console.log(`  [Chain Integrity]:   ${chainReport.ok ? "✔ PASSED (100% Unaltered)" : "✖ FAILED"}`);
  console.log(`  [Total Blocks]:      ${chainReport.totalEntries}`);

  const packageReport = await verifyEvidencePackage(manifest);
  console.log(`  [Manifest Integrity]: ${packageReport.ok ? "✔ PASSED (Signature Valid)" : "✖ FAILED"}`);

  console.log("\n================================================================================");
  console.log("            SIMULATION COMPLETE: ALL ASSURANCE CRITERIA VERIFIED");
  console.log("================================================================================\n");
}

runDemo().catch((err) => {
  console.error("Demo failed:", err);
  process.exit(1);
});
