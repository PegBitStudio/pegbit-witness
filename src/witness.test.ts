/**
 * PegBit Witness — Comprehensive Test Suite
 * 
 * Tests:
 * 1. Cryptographic Sealing & Canonicalization
 * 2. Tamper-Evidence & Integrity Verification
 * 3. Merkle Tree Generation & Inclusion Proofs
 * 4. AI Audit Readiness GRC Service (.kiro/specs/witness-ai-audit-readiness)
 * 5. Offline Independent Verifier
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { canonical, GENESIS, memorySink, record, seal, sha256 } from "./audit.ts";
import type { AuditEntry, SealedEntry } from "./contract.ts";
import { computeMerkleRoot, createMerkleBatch, generateMerkleProof, hashLeaf, verifyMerkleProof } from "./merkle.ts";
import { AIAuditReadinessService, READINESS_DISCLAIMER } from "./readiness.ts";
import { verifyEvidenceChain, verifyEvidencePackage } from "./verifier.ts";

const createSampleEntry = (n: number, outcome: string = "ok"): AuditEntry => ({
  traceId: `trace_${n}`,
  at: new Date(Date.UTC(2026, 9, 28, 12, n)).toISOString(),
  subjectId: `agent_loan_evaluator_${n % 3}`,
  tenantId: "tenant_bank_corp",
  systemId: "sys_loan_underwriter_v1",
  operation: "prompt_completion",
  summary: `Credit assessment for applicant ${n}`,
  outcome,
  provider: "openai",
  model: "gpt-4o",
  latencyMs: 342,
  usage: {
    promptTokens: 1200,
    completionTokens: 180,
    totalTokens: 1380,
  },
  payloadProof: {
    inputHash: "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef",
    outputHash: "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321",
  },
});

async function generateChain(count: number): Promise<SealedEntry[]> {
  const chain: SealedEntry[] = [];
  for (let i = 0; i < count; i++) {
    const previous = chain.length > 0 ? chain[chain.length - 1]! : null;
    chain.push(await seal(createSampleEntry(i), previous));
  }
  return chain;
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. CANONICALIZATION & CRYPTOGRAPHIC SEALING
// ─────────────────────────────────────────────────────────────────────────────

describe("1. Canonicalization & Sealing Engine", () => {
  it("enforces key-sorting regardless of insertion order", () => {
    const objA = { z: 1, a: 2, m: { y: "bar", x: "foo" } };
    const objB = { a: 2, m: { x: "foo", y: "bar" }, z: 1 };
    assert.equal(canonical(objA), canonical(objB));
  });

  it("seals genesis block with prevHash = 'genesis' and seq = 0", async () => {
    const first = await seal(createSampleEntry(0), null);
    assert.equal(first.seal.seq, 0);
    assert.equal(first.seal.prevHash, GENESIS);
    assert.match(first.seal.hash, /^[0-9a-f]{64}$/);
  });

  it("advances sequence numbers and chains prevHash correctly", async () => {
    const chain = await generateChain(3);
    assert.equal(chain[0]!.seal.seq, 0);
    assert.equal(chain[1]!.seal.seq, 1);
    assert.equal(chain[2]!.seal.seq, 2);
    assert.equal(chain[1]!.seal.prevHash, chain[0]!.seal.hash);
    assert.equal(chain[2]!.seal.prevHash, chain[1]!.seal.hash);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. TAMPER-DETECTION & VERIFIER
// ─────────────────────────────────────────────────────────────────────────────

describe("2. Tamper-Evidence & Verification", () => {
  it("passes an untampered chain", async () => {
    const chain = await generateChain(10);
    const report = await verifyEvidenceChain(chain);
    assert.equal(report.ok, true);
    assert.equal(report.totalEntries, 10);
    assert.equal(report.firstSeq, 0);
    assert.equal(report.lastSeq, 9);
  });

  it("catches in-place content tampering (e.g. changing outcome or prompt)", async () => {
    const chain = await generateChain(5);
    // Malicious admin changes outcome from 'ok' to 'refusal'
    chain[2] = { ...chain[2]!, outcome: "refusal" };

    const report = await verifyEvidenceChain(chain);
    assert.equal(report.ok, false);
    assert.equal(report.brokenAt, 2);
    assert.match(report.failureReason!, /altered after sealing/i);
  });

  it("catches deleted entries (sequence gap attack)", async () => {
    const chain = await generateChain(6);
    // Drop block index 2
    const tampered = [chain[0]!, chain[1]!, chain[3]!, chain[4]!, chain[5]!];

    const report = await verifyEvidenceChain(tampered);
    assert.equal(report.ok, false);
    assert.equal(report.brokenAt, 2);
    assert.match(report.failureReason!, /sequence break/i);
  });

  it("catches swapped or reordered entries", async () => {
    const chain = await generateChain(4);
    // Swap index 1 and 2
    const tampered = [chain[0]!, chain[2]!, chain[1]!, chain[3]!];

    const report = await verifyEvidenceChain(tampered);
    assert.equal(report.ok, false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. MERKLE TREE & BATCH INCLUSION PROOFS
// ─────────────────────────────────────────────────────────────────────────────

describe("3. Merkle Trees & Anti-Truncation Proofs", () => {
  it("computes deterministic Merkle root across batch of entries", async () => {
    const chain = await generateChain(8);
    const batch = await createMerkleBatch("batch_2026_10_28_h12", chain);

    assert.equal(batch.leafCount, 8);
    assert.equal(batch.firstSeq, 0);
    assert.equal(batch.lastSeq, 7);
    assert.match(batch.rootHash, /^[0-9a-f]{64}$/);
  });

  it("generates and verifies valid inclusion proofs for any leaf", async () => {
    const chain = await generateChain(7); // Odd count to test self-pairing
    const leafHashes = chain.map((e) => e.seal.hash);
    const targetIdx = 4;

    const proof = await generateMerkleProof(leafHashes, targetIdx);
    assert.equal(proof.leafHash, await hashLeaf(leafHashes[targetIdx]!));

    const isValid = await verifyMerkleProof(proof);
    assert.equal(isValid, true);
  });

  it("fails verification if proof or leaf is tampered with", async () => {
    const chain = await generateChain(6);
    const leafHashes = chain.map((e) => e.seal.hash);
    const proof = await generateMerkleProof(leafHashes, 2);

    // Tamper with leaf hash
    const fakeProof = { ...proof, leafHash: "0000000000000000000000000000000000000000000000000000000000000000" };
    const isValid = await verifyMerkleProof(fakeProof);
    assert.equal(isValid, false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. AI AUDIT READINESS SERVICE (GRC & ISO 42001)
// ─────────────────────────────────────────────────────────────────────────────

describe("4. AI Audit Readiness Service (.kiro Requirements)", () => {
  it("enforces legal review owner before enabling EU AI Act mappings (Req 1.4)", () => {
    const service = new AIAuditReadinessService();

    assert.throws(
      () => {
        service.registerSystem({
          id: "sys_hr_recruiter",
          name: "Autonomous CV Screener",
          owner: "hr_director",
          intendedPurpose: "Resume ranking",
          deploymentContext: "Enterprise Recruitment",
          lifecycleState: "production",
          role: "deployer",
          frameworks: ["EU AI Act"], // Missing legalReviewOwner
        });
      },
      /legal-review owner is mandatory/i
    );
  });

  it("registers an Evidence_Gap when an AI system lacks an assigned owner (Req 2.3)", () => {
    const service = new AIAuditReadinessService();

    service.registerSystem({
      id: "sys_credit_agent",
      name: "Credit Decisioning Agent",
      owner: null, // Unassigned owner
      intendedPurpose: "Lending evaluation",
      deploymentContext: "Banking Retail",
      lifecycleState: "validation",
      role: "deployer",
      frameworks: ["ISO/IEC 42001:2023"],
    });

    const gaps = service.getGaps("sys_credit_agent");
    assert.equal(gaps.length, 1);
    assert.equal(gaps[0]!.gapType, "unassigned_owner");
    assert.equal(gaps[0]!.status, "open");
  });

  it("automatically closes unassigned_owner gap when owner is updated (Req 2.4)", () => {
    const service = new AIAuditReadinessService();

    service.registerSystem({
      id: "sys_credit_agent_2",
      name: "Credit Agent",
      owner: null,
      intendedPurpose: "Lending",
      deploymentContext: "Banking",
      lifecycleState: "validation",
      role: "deployer",
      frameworks: ["ISO/IEC 42001:2023"],
    });

    // Update with owner
    service.updateSystem("sys_credit_agent_2", { owner: "sarah_cro" }, "admin", "Assigned CRO as owner");

    const gaps = service.getGaps("sys_credit_agent_2");
    assert.equal(gaps[0]!.status, "closed");
    assert.match(gaps[0]!.closure!.rationale, /owner assigned/i);
  });

  it("calculates readiness score and creates Evidence_Package with manifest hash (Req 7, 8)", async () => {
    const service = new AIAuditReadinessService();

    service.registerSystem({
      id: "sys_claims_agent",
      name: "Claims Settlement Agent",
      owner: "claims_vp",
      intendedPurpose: "Automated settlements",
      deploymentContext: "Insurance Claims",
      lifecycleState: "production",
      role: "deployer",
      frameworks: ["ISO/IEC 42001:2023", "NIST AI RMF"],
    });

    // Add control claim with no evidence -> triggers gap
    service.addControlClaim({
      id: "claim_gov_1",
      systemId: "sys_claims_agent",
      framework: "ISO/IEC 42001:2023",
      objectiveId: "A.6.2",
      claimText: "Operational model logs are sealed and checked for drift.",
      owner: "claims_vp",
      linkedEvidenceIds: [],
    });

    let readiness = service.calculateReadiness("sys_claims_agent");
    assert.equal(readiness.totalClaims, 1);
    assert.equal(readiness.completeClaims, 0);
    assert.equal(readiness.openGaps, 1);
    assert.equal(readiness.completenessRatio, 0);
    assert.equal(readiness.disclaimer, READINESS_DISCLAIMER);

    // Attach verified evidence item
    service.attachEvidenceToClaim("claim_gov_1", {
      id: "ev_chain_extract_01",
      systemId: "sys_claims_agent",
      category: "cryptographic_proof",
      representation: "metadata_only",
      hash: "3b08e268a735c023d83d1c8f8b80b7b629b1d0cd1a97d19fa442d2a45a6c92d0",
      createdAt: new Date().toISOString(),
      owner: "claims_vp",
      integrityVerified: true,
    });

    readiness = service.calculateReadiness("sys_claims_agent");
    assert.equal(readiness.completeClaims, 1);
    assert.equal(readiness.completenessRatio, 1.0);
    assert.equal(readiness.openGaps, 0);

    // Export Evidence Package
    const manifest = await service.exportEvidencePackage(
      "manifest_2026_q3_claims",
      "sys_claims_agent",
      "claims_auditor_user",
      { fromDate: "2026-07-01", toDate: "2026-09-30" },
      { verified: true, chainLength: 4200 }
    );

    assert.equal(manifest.items.length, 1);
    assert.match(manifest.manifestHash, /^[0-9a-f]{64}$/);

    // Verify Evidence Package using Verifier
    const packageReport = await verifyEvidencePackage(manifest);
    assert.equal(packageReport.ok, true);
    assert.equal(packageReport.manifestHashValid, true);
  });
});
