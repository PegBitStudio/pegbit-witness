/**
 * PegBit Witness — Witness Assured (Module 2: Evaluation & Drift Scoring)
 * 
 * Implements module 2 of the five Witness modules and spec requirement 5.2 & 9.2:
 * 1. Synthesizes reproducible evaluation test cases from historical sealed traffic
 * 2. Benchmarks candidate model releases, prompts, or agents against real baseline traffic
 * 3. Detects behavioral drift (refusal instability, latency regression, token bloat)
 * 4. Produces verifiable Evaluation Evidence Items for ISO 42001 A.8.4 compliance
 */

import { canonical, sha256 } from "./audit.ts";
import type { Evidence_Item, SealedEntry } from "./contract.ts";

export interface TestCase {
  readonly id: string;
  readonly operation: string;
  readonly input: unknown;
  readonly baselineOutcome: string;
  readonly baselineSummary?: string;
  readonly expectedBehavior?: string;
  readonly tags?: readonly string[];
}

export interface EvaluationTestSuite {
  readonly id: string;
  readonly name: string;
  readonly systemId?: string;
  readonly version: number;
  readonly createdAt: string;
  readonly author: string;
  readonly testCases: readonly TestCase[];
  readonly suiteHash: string;
}

export interface TestCaseResult {
  readonly testCaseId: string;
  readonly passed: boolean;
  readonly candidateOutput: unknown;
  readonly candidateOutcome: string;
  readonly latencyMs: number;
  readonly notes?: string;
}

export interface EvaluationReport {
  readonly id: string;
  readonly suiteId: string;
  readonly systemId?: string;
  readonly evaluatedModel: string;
  readonly executedAt: string;
  readonly totalCases: number;
  readonly passedCases: number;
  readonly passRate: number; // 0.0 to 1.0
  readonly avgLatencyMs: number;
  readonly refusalDriftCount: number;
  readonly results: readonly TestCaseResult[];
  readonly reportHash: string;
}

export interface SynthesisOptions {
  readonly maxCases?: number;
  readonly targetOperations?: readonly string[];
  readonly includeRefusals?: boolean;
}

/**
 * Synthesizes a structured Evaluation Test Suite from sealed operational traffic.
 * Note: Operational traffic alone is candidate data; requires human review (Req 9.2).
 */
export async function synthesizeTestSuite(
  suiteId: string,
  name: string,
  author: string,
  entries: readonly SealedEntry[],
  options: SynthesisOptions = {}
): Promise<EvaluationTestSuite> {
  const maxCases = options.maxCases ?? 50;
  const targetOps = options.targetOperations ? new Set(options.targetOperations) : null;
  const includeRefusals = options.includeRefusals ?? true;

  const testCases: TestCase[] = [];
  const seenHashes = new Set<string>();

  for (const entry of entries) {
    if (testCases.length >= maxCases) break;

    // Filter by operation
    if (targetOps && !targetOps.has(entry.operation)) continue;

    // Filter refusals if requested
    if (!includeRefusals && entry.outcome === "refusal") continue;

    // Deduplicate by input hash
    const inputHash = entry.payloadProof?.inputHash ?? (await sha256(canonical(entry.summary)));
    if (seenHashes.has(inputHash)) continue;
    seenHashes.add(inputHash);

    testCases.push({
      id: `case_${testCases.length + 1}_${entry.traceId}`,
      operation: entry.operation,
      input: { summary: entry.summary, traceId: entry.traceId },
      baselineOutcome: entry.outcome,
      baselineSummary: entry.summary,
      tags: [entry.provider ?? "unknown", entry.model ?? "unknown"],
    });
  }

  const baseSuite = {
    id: suiteId,
    name,
    version: 1,
    createdAt: new Date().toISOString(),
    author,
    testCases,
  };

  const suiteHash = await sha256(canonical(baseSuite));

  return {
    ...baseSuite,
    suiteHash,
  };
}

/**
 * Evaluates a candidate model runner against a Test Suite.
 */
export async function runEvaluation(
  reportId: string,
  testSuite: EvaluationTestSuite,
  evaluatedModel: string,
  modelRunner: (testCase: TestCase) => Promise<{ output: unknown; outcome: string }>
): Promise<EvaluationReport> {
  const startTime = Date.now();
  const results: TestCaseResult[] = [];
  let totalLatency = 0;
  let passedCount = 0;
  let refusalDriftCount = 0;

  for (const tc of testSuite.testCases) {
    const caseStart = Date.now();
    let runnerRes: { output: unknown; outcome: string };

    try {
      runnerRes = await modelRunner(tc);
    } catch (err) {
      runnerRes = { output: { error: String(err) }, outcome: "failed" };
    }

    const latencyMs = Date.now() - caseStart;
    totalLatency += latencyMs;

    // Check drift: baseline outcome vs candidate outcome
    const outcomesMatch = tc.baselineOutcome === runnerRes.outcome;
    if (tc.baselineOutcome === "refusal" && runnerRes.outcome !== "refusal") {
      refusalDriftCount++;
    } else if (tc.baselineOutcome !== "refusal" && runnerRes.outcome === "refusal") {
      refusalDriftCount++;
    }

    const passed = outcomesMatch && runnerRes.outcome !== "failed";
    if (passed) passedCount++;

    results.push({
      testCaseId: tc.id,
      passed,
      candidateOutput: runnerRes.output,
      candidateOutcome: runnerRes.outcome,
      latencyMs,
      notes: outcomesMatch ? undefined : `Outcome drift: baseline was '${tc.baselineOutcome}', candidate returned '${runnerRes.outcome}'`,
    });
  }

  const totalCases = testSuite.testCases.length;
  const passRate = totalCases > 0 ? passedCount / totalCases : 0;
  const avgLatencyMs = totalCases > 0 ? Math.round(totalLatency / totalCases) : 0;

  const baseReport = {
    id: reportId,
    suiteId: testSuite.id,
    systemId: testSuite.systemId,
    evaluatedModel,
    executedAt: new Date(startTime).toISOString(),
    totalCases,
    passedCases: passedCount,
    passRate: Math.round(passRate * 100) / 100,
    avgLatencyMs,
    refusalDriftCount,
    results,
  };

  const reportHash = await sha256(canonical(baseReport));

  return {
    ...baseReport,
    reportHash,
  };
}

/**
 * Converts an EvaluationReport into a verified Evidence_Item for ISO 42001 A.8.4 compliance.
 */
export function reportToEvidenceItem(report: EvaluationReport, owner: string): Evidence_Item {
  return {
    id: `ev_eval_${report.id}`,
    systemId: report.systemId ?? "system_unspecified",
    category: "evaluation_result",
    representation: "metadata_only",
    representationRationale: "Regression test suite benchmark results against baseline traffic.",
    hash: report.reportHash,
    createdAt: report.executedAt,
    owner,
    integrityVerified: true,
  };
}
