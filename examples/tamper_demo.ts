/**
 * PegBit Witness — Interactive Tamper-Injection Proof Drill
 * 
 * Demonstrates the core value proposition in 5 seconds:
 * 1. Generates an authentic chain of 5 enterprise loan decisions.
 * 2. Simulates an internal rogue administrator modifying an entry after the fact.
 * 3. Shows how standard database logs miss the edit, while PegBit Witness instantly catches it.
 */

import { seal } from "../src/audit.ts";
import type { AuditEntry, SealedEntry } from "../src/contract.ts";
import { verifyEvidenceChain } from "../src/verifier.ts";

async function runTamperDrill() {
  console.log("================================================================================");
  console.log("       PEGBIT WITNESS™ — LIVE TAMPER-INJECTION PROOF DRILL");
  console.log("================================================================================\n");

  const rawEntries: AuditEntry[] = [
    {
      traceId: "tx_loan_101",
      at: "2026-10-29T13:00:00Z",
      subjectId: "loan_officer_dan",
      tenantId: "meridian_bank",
      operation: "credit_decision",
      summary: "Applicant 101: Approved $100k credit line",
      outcome: "ok",
      provider: "anthropic",
      model: "claude-3-5-sonnet",
      payloadProof: {
        inputHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        outputHash: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      },
    },
    {
      traceId: "tx_loan_102",
      at: "2026-10-29T13:05:00Z",
      subjectId: "loan_officer_dan",
      tenantId: "meridian_bank",
      operation: "credit_decision",
      summary: "Applicant 102: Refused due to AML sanctions match",
      outcome: "refusal",
      provider: "anthropic",
      model: "claude-3-5-sonnet",
      payloadProof: {
        inputHash: "ca978112ca1bbdcafac231b39a23dc4da786081cd1e14eed64728b380a956dd8",
        outputHash: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
      },
    },
    {
      traceId: "tx_loan_103",
      at: "2026-10-29T13:10:00Z",
      subjectId: "loan_officer_sarah",
      tenantId: "meridian_bank",
      operation: "credit_decision",
      summary: "Applicant 103: Approved $50k credit line",
      outcome: "ok",
      provider: "openai",
      model: "gpt-4o",
      payloadProof: {
        inputHash: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
        outputHash: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      },
    },
  ];

  console.log("▶ [Step 1] Sealing 3 transactions into the cryptographic chain...");
  const chain: SealedEntry[] = [];
  for (const entry of rawEntries) {
    const prev = chain.length > 0 ? chain[chain.length - 1]! : null;
    const sealed = await seal(entry, prev);
    chain.push(sealed);
    console.log(`  [Block #${sealed.seal.seq}] ${sealed.summary}`);
    console.log(`    Hash:     ${sealed.seal.hash}`);
    console.log(`    PrevHash: ${sealed.seal.prevHash}\n`);
  }

  console.log("▶ [Step 2] Auditing pristine chain before any attack...");
  let report = await verifyEvidenceChain(chain);
  console.log(`  Verdict: \x1b[32m✔ ${report.ok ? "CHAIN INTACT (100% Verifiable)" : "FAILED"}\x1b[0m\n`);

  console.log("▶ [Step 3] Simulating Rogue Insider Attack...");
  console.log("  A database admin silently edits Block #1 in the database:");
  console.log("  - Original: 'Applicant 102: Refused due to AML sanctions match' [outcome: refusal]");
  console.log("  - Tampered: 'Applicant 102: Approved $250k'                   [outcome: ok]");
  
  // The realistic attack: Quiet in-place database row modification
  chain[1] = {
    ...chain[1]!,
    summary: "Applicant 102: Approved $250k",
    outcome: "ok",
  };

  console.log("\n▶ [Step 4] Running Independent Offline Verifier over tampered chain...");
  report = await verifyEvidenceChain(chain);

  if (!report.ok) {
    console.log(`  \x1b[31m✖ TAMPERING INSTANTLY DETECTED\x1b[0m`);
    console.log(`  Broken at Block Index: \x1b[33m#${report.brokenAt}\x1b[0m`);
    console.log(`  Cryptographic Reason:  \x1b[31m${report.failureReason}\x1b[0m`);
    console.log(`  Total Blocks Verified: ${report.totalEntries}`);
  } else {
    console.log("  Failed to detect tampering.");
  }

  console.log("\n================================================================================");
  console.log(" CONCLUSION: Tampering cannot be done quietly. The evidence seal holds.");
  console.log("================================================================================\n");
}

runTamperDrill().catch((err) => {
  console.error(err);
  process.exit(1);
});
