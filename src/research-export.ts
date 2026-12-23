/**
 * A research export: what a real evidence chain looks like, as numbers, with nothing private in it.
 *
 * It is meant for reporting a real run (counts, event types, whether it verifies) without handing over the
 * file. Left out on purpose: file names and paths, agent, tool, subject and model names, summaries, excerpts,
 * personal-data fingerprints, workspace and organisation names, and every content hash. What stays: counts,
 * the fixed event-type names Witness itself writes, whole days (not times of day), the chain's first and last
 * hash (which say nothing about content), and whether the chain and its timestamp receipts verify.
 */
import type { SealedEntry } from "./contract.ts";
import { verifyEvidenceChain } from "./verifier.ts";
import { cutOffMessage, verifyAnchors, type AnchorLine } from "./anchor-check.ts";

export interface ResearchExport {
  readonly schema: "pegbit-witness-research-export";
  readonly version: 1;
  readonly generatedAt: string;
  readonly product?: string;
  readonly verification: {
    readonly mode: "chain-and-receipts" | "chain-only";
    readonly chainIntact: boolean;
    readonly entries: number;
    readonly firstSeq: number | null;
    readonly lastSeq: number | null;
    readonly receipts: number | null;
    readonly receiptsAllMatch: boolean | null;
    readonly timestampsFromPublicAuthority: number | null;
    readonly entriesNotYetTimestamped: number | null;
    readonly endingCutOff: boolean | null;
    readonly problems: readonly string[];
  };
  readonly chain: { readonly firstHash: string | null; readonly lastHash: string | null };
  readonly span: { readonly firstDay: string | null; readonly lastDay: string | null; readonly activeDays: number };
  readonly totals: {
    readonly events: number;
    readonly byOperation: Readonly<Record<string, number>>;
    readonly byOutcome: Readonly<Record<string, number>>;
    readonly byDecision: Readonly<Record<string, number>>;
    readonly watchOnlyWouldHaveActed: number;
  };
  readonly actors: { readonly distinctSubjects: number; readonly distinctTools: number; readonly distinctModels: number };
  readonly perDay: readonly { readonly day: string; readonly events: number }[];
  readonly excludedOnPurpose: string;
}

const SAFE_NAME = /^[a-z0-9_.-]{1,40}$/;
const bump = (m: Map<string, number>, key: string) => m.set(key, (m.get(key) ?? 0) + 1);
const sorted = (m: Map<string, number>) => Object.fromEntries([...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));

export async function buildResearchExport(input: { entries: readonly SealedEntry[]; anchors: readonly AnchorLine[] | null; product?: string; now?: Date }): Promise<ResearchExport> {
  const { entries, anchors } = input;
  const chain = await verifyEvidenceChain(entries);
  const problems: string[] = [];
  if (!chain.ok) problems.push(`The chain is broken at entry ${chain.brokenAt}: ${chain.failureReason}`);

  let receipts: number | null = null;
  let receiptsAllMatch: boolean | null = null;
  let publicTs: number | null = null;
  let tail: number | null = null;
  let cutOff: boolean | null = null;
  if (anchors) {
    const check = await verifyAnchors(entries, anchors);
    receipts = check.results.length;
    const bad = check.results.filter((r) => !r.ok);
    receiptsAllMatch = bad.length === 0;
    for (const r of bad) problems.push(`Timestamp receipt ${r.batchId} does not match the evidence: ${r.reason}`);
    publicTs = check.results.filter((r) => r.ok && r.timestamp?.trusted).length;
    tail = check.unanchored;
    cutOff = check.endsBeforeReceipts;
    if (cutOff) problems.push(cutOffMessage(check));
  }

  const ops = new Map<string, number>();
  const outcomes = new Map<string, number>();
  const decisions = new Map<string, number>();
  const days = new Map<string, number>();
  const subjects = new Set<string>();
  const tools = new Set<string>();
  const models = new Set<string>();
  let watchOnly = 0;
  for (const e of entries) {
    bump(ops, SAFE_NAME.test(e.operation) ? e.operation : "other");
    bump(outcomes, SAFE_NAME.test(String(e.outcome)) ? String(e.outcome) : "other");
    if (e.security?.decision) bump(decisions, e.security.decision);
    if (e.security?.watchOnly) watchOnly++;
    if (/^\d{4}-\d{2}-\d{2}/.test(e.at)) bump(days, e.at.slice(0, 10));
    if (e.subjectId) subjects.add(e.subjectId);
    if (e.actionMetadata?.toolName) tools.add(e.actionMetadata.toolName);
    if (e.model) models.add(e.model);
  }
  const perDay = [...days.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([day, events]) => ({ day, events }));

  return {
    schema: "pegbit-witness-research-export",
    version: 1,
    generatedAt: (input.now ?? new Date()).toISOString(),
    ...(input.product ? { product: input.product } : {}),
    verification: {
      mode: anchors ? "chain-and-receipts" : "chain-only",
      chainIntact: chain.ok,
      entries: chain.totalEntries,
      firstSeq: chain.firstSeq,
      lastSeq: chain.lastSeq,
      receipts, receiptsAllMatch, timestampsFromPublicAuthority: publicTs, entriesNotYetTimestamped: tail, endingCutOff: cutOff,
      problems,
    },
    chain: { firstHash: entries.length ? entries[0]!.seal.hash : null, lastHash: entries.length ? entries[entries.length - 1]!.seal.hash : null },
    span: { firstDay: perDay[0]?.day ?? null, lastDay: perDay[perDay.length - 1]?.day ?? null, activeDays: perDay.length },
    totals: { events: entries.length, byOperation: sorted(ops), byOutcome: sorted(outcomes), byDecision: sorted(decisions), watchOnlyWouldHaveActed: watchOnly },
    actors: { distinctSubjects: subjects.size, distinctTools: tools.size, distinctModels: models.size },
    perDay,
    excludedOnPurpose: "File names and paths; agent, tool, subject, model, workspace and organisation names; summaries and excerpts; personal-data fingerprints; content hashes; times of day.",
  };
}
