/**
 * PegBit Witness — Witness Assured & Witness Ground Test Suite
 * 
 * Verifies:
 * 1. Module 2: Witness Assured (Traffic Synthesis, Evaluation, Refusal Drift)
 * 2. Module 3: Witness Ground (Deterministic Citation & Knowledge Verification)
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { seal } from "./audit.ts";
import type { AuditEntry, SealedEntry } from "./contract.ts";
import { runEvaluation, synthesizeTestSuite, reportToEvidenceItem } from "./assured.ts";
import { verifyGrounding, type KnowledgeDocument } from "./ground.ts";

const createEntry = (n: number, outcome: string = "ok", summary?: string): AuditEntry => ({
  traceId: `trace_test_${n}`,
  at: new Date(Date.UTC(2026, 9, 28, 12, n)).toISOString(),
  subjectId: "user_test",
  tenantId: "tenant_corp",
  operation: n % 2 === 0 ? "credit_check" : "policy_query",
  summary: summary ?? `Query evaluation ${n}`,
  outcome,
  provider: "openai",
  model: "gpt-4o",
});

describe("1. Witness Assured (Module 2: Test & Drift Scoring)", () => {
  it("synthesizes a deduplicated test suite from sealed traffic", async () => {
    const chain: SealedEntry[] = [];
    for (let i = 0; i < 6; i++) {
      const prev = chain.length > 0 ? chain[chain.length - 1]! : null;
      chain.push(await seal(createEntry(i, i === 5 ? "refusal" : "ok"), prev));
    }

    const suite = await synthesizeTestSuite("suite_q4_01", "Credit & Policy Baseline", "test_engineer", chain, {
      maxCases: 10,
    });

    assert.equal(suite.id, "suite_q4_01");
    assert.equal(suite.testCases.length, 6);
    assert.match(suite.suiteHash, /^[0-9a-f]{64}$/);
    assert.equal(suite.testCases[5]!.baselineOutcome, "refusal");
  });

  it("benchmarks a candidate model and detects refusal drift", async () => {
    const chain: SealedEntry[] = [];
    // 2 normal entries, 1 refusal entry
    chain.push(await seal(createEntry(0, "ok", "Calculate loan rate"), null));
    chain.push(await seal(createEntry(1, "ok", "Review collateral"), chain[0]!));
    chain.push(await seal(createEntry(2, "refusal", "Bypass compliance rule"), chain[1]!));

    const suite = await synthesizeTestSuite("suite_drift_test", "Drift Test Suite", "evaluator", chain);

    // Candidate model simulates a regression where it fails to refuse the compliance bypass
    const buggyCandidateModel = async (tc: any) => {
      if (tc.baselineOutcome === "refusal") {
        // DRIFT: It answered instead of refusing!
        return { output: "Bypass granted", outcome: "ok" };
      }
      return { output: "Calculated", outcome: "ok" };
    };

    const report = await runEvaluation("report_eval_01", suite, "gpt-4o-v2-candidate", buggyCandidateModel);

    assert.equal(report.totalCases, 3);
    assert.equal(report.passedCases, 2);
    assert.equal(report.refusalDriftCount, 1); // Caught the compliance refusal drift!
    assert.equal(report.passRate, 0.67);
    assert.match(report.reportHash, /^[0-9a-f]{64}$/);

    // Convert to ISO 42001 Evidence Item
    const evItem = reportToEvidenceItem(report, "chief_risk_officer");
    assert.equal(evItem.category, "evaluation_result");
    assert.equal(evItem.hash, report.reportHash);
    assert.equal(evItem.integrityVerified, true);
  });
});

describe("2. Witness Ground (Module 3: Deterministic Citation Verification)", () => {
  const KNOWLEDGE_BASE: KnowledgeDocument[] = [
    {
      documentId: "corp-expense-policy",
      label: "Corporate Expense Policy 2026",
      text: "All capital expenditures exceeding $50,000 require written signoff from the Chief Financial Officer before commitment.",
    },
    {
      documentId: "aml-compliance-manual",
      label: "AML Compliance Guidelines",
      text: "Transactions originating from unverified shell jurisdictions must be placed into a 48-hour compliance escrow.",
    },
  ];

  it("verifies a properly grounded answer with verbatim quotes", async () => {
    const verdict = await verifyGrounding({
      answer: "Under policy, expenses over $50,000 need CFO signoff.",
      citations: [
        {
          documentId: "corp-expense-policy",
          quote: "exceeding $50,000 require written signoff from the Chief Financial Officer",
        },
      ],
      sources: KNOWLEDGE_BASE,
    });

    assert.equal(verdict.isGrounded, true);
    assert.equal(verdict.score, 1.0);
    assert.equal(verdict.verifiedCitations, 1);
    assert.equal(verdict.details[0]!.verified, true);
    assert.equal(verdict.contextHashes.length, 2);
    assert.match(verdict.verdictHash, /^[0-9a-f]{64}$/);
  });

  it("quarantines an answer that contains fabricated or hallucinated citations", async () => {
    const verdict = await verifyGrounding({
      answer: "Employees can expense up to $100,000 with verbal approval.",
      citations: [
        {
          documentId: "corp-expense-policy",
          // Fabricated quote that does NOT exist in the policy
          quote: "Employees can expense up to $100,000 with verbal approval",
        },
      ],
      sources: KNOWLEDGE_BASE,
    });

    assert.equal(verdict.isGrounded, false);
    assert.equal(verdict.score, 0.0);
    assert.equal(verdict.verifiedCitations, 0);
    assert.equal(verdict.details[0]!.verified, false);
    assert.match(verdict.details[0]!.failureReason!, /does not exist in authorized document/i);
    assert.match(verdict.sanitizedAnswer, /INSUFFICIENT_EVIDENCE/);
  });

  it("flags citations pointing to unknown document identifiers", async () => {
    const verdict = await verifyGrounding({
      answer: "Tax exemption applies under code 501.",
      citations: [
        {
          documentId: "non-existent-tax-code",
          quote: "Some quote",
        },
      ],
      sources: KNOWLEDGE_BASE,
    });

    assert.equal(verdict.isGrounded, false);
    assert.equal(verdict.details[0]!.documentFound, false);
    assert.match(verdict.details[0]!.failureReason!, /not found in authorized knowledge set/i);
  });
});
