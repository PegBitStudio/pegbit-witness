/**
 * An evidence bundle: the evidence AND its timestamp receipts in ONE file, so they cannot be separated
 * on the way to an auditor. A bundle is checked by the same logic as a pair of files, plus its own
 * manifest, which says how many entries and receipts it should hold and where the chain ends.
 *
 * It does not claim anything itself: whoever opens it recomputes everything from the entries.
 */
import type { SealedEntry } from "./contract.ts";
import { verifyEvidenceChain, type ChainVerificationReport } from "./verifier.ts";
import { cutOffMessage, verifyAnchors, type AnchorCheck, type AnchorLine } from "./anchor-check.ts";

export const BUNDLE_FORMAT = "pegbit-witness-evidence-bundle";

export interface BundleManifest {
  readonly entries: number;
  readonly firstSeq: number | null;
  readonly lastSeq: number | null;
  readonly lastHash: string | null;
  readonly anchors: number;
  /** True when timestamp receipts exist for this evidence, so a bundle without them must be refused. */
  readonly anchorsExpected: boolean;
  /** Why there are no receipts, when none exist yet (for example a brand-new chain). */
  readonly noAnchorsReason?: string;
}

export interface EvidenceBundle {
  readonly format: typeof BUNDLE_FORMAT;
  readonly version: 1;
  readonly createdAt: string;
  readonly product?: string;
  readonly workspace?: string;
  readonly manifest: BundleManifest;
  readonly evidence: readonly SealedEntry[];
  readonly anchors: readonly AnchorLine[];
}

export function makeBundle(input: { entries: readonly SealedEntry[]; anchors: readonly AnchorLine[]; product?: string; workspace?: string; noAnchorsReason?: string; now?: Date }): EvidenceBundle {
  const { entries, anchors } = input;
  const last = entries[entries.length - 1];
  return {
    format: BUNDLE_FORMAT,
    version: 1,
    createdAt: (input.now ?? new Date()).toISOString(),
    ...(input.product ? { product: input.product } : {}),
    ...(input.workspace ? { workspace: input.workspace } : {}),
    manifest: {
      entries: entries.length,
      firstSeq: entries.length ? entries[0]!.seal.seq : null,
      lastSeq: last ? last.seal.seq : null,
      lastHash: last ? last.seal.hash : null,
      anchors: anchors.length,
      anchorsExpected: anchors.length > 0,
      ...(anchors.length === 0 ? { noAnchorsReason: input.noAnchorsReason ?? "No timestamp receipt had been made yet" } : {}),
    },
    evidence: entries,
    anchors,
  };
}

/** True when a file's start says it is a bundle (a bundle writes its format first). */
export function looksLikeBundle(startOfFile: string): boolean {
  return startOfFile.slice(0, 400).includes(`"format":"${BUNDLE_FORMAT}"`) || startOfFile.slice(0, 400).includes(`"format": "${BUNDLE_FORMAT}"`);
}

export interface BundleVerdict {
  readonly ok: boolean;
  /** Every reason the bundle cannot be trusted, in plain words. Empty when ok. */
  readonly problems: readonly string[];
  readonly chain: ChainVerificationReport;
  readonly anchors: AnchorCheck | null;
}

/** Checks a bundle end to end. Anything wrong is listed in `problems`; nothing is only a warning. */
export async function verifyBundle(input: unknown): Promise<BundleVerdict> {
  const problems: string[] = [];
  const empty: ChainVerificationReport = { ok: false, totalEntries: 0, firstSeq: null, lastSeq: null, verifiedAt: new Date().toISOString() };
  const b = input as Partial<EvidenceBundle> | null;
  if (!b || typeof b !== "object" || b.format !== BUNDLE_FORMAT || b.version !== 1 || !Array.isArray(b.evidence) || !Array.isArray(b.anchors) || !b.manifest || typeof b.manifest !== "object") {
    return { ok: false, problems: ["This is not a Witness evidence bundle, or it is damaged."], chain: empty, anchors: null };
  }
  const entries = b.evidence as readonly SealedEntry[];
  const anchors = b.anchors as readonly AnchorLine[];
  const m = b.manifest as BundleManifest;

  const chain = await verifyEvidenceChain(entries);
  if (!chain.ok) problems.push(`The evidence chain is broken at entry ${chain.brokenAt}: ${chain.failureReason}`);

  // The manifest says what the bundle should hold. A mismatch means something was added or taken out.
  const last = entries[entries.length - 1];
  if (m.entries !== entries.length) problems.push(`The manifest says ${m.entries} entries but the bundle holds ${entries.length}.`);
  if (m.anchors !== anchors.length) problems.push(`The manifest says ${m.anchors} timestamp receipts but the bundle holds ${anchors.length}.`);
  if ((m.lastSeq ?? null) !== (last ? last.seal.seq : null) || (m.lastHash ?? null) !== (last ? last.seal.hash : null)) problems.push("The manifest says the chain ends somewhere else than where it does.");

  if (m.anchorsExpected && anchors.length === 0) problems.push("The timestamp receipts are missing from a bundle that was made with them. A cut-off ending or a fully re-sealed copy cannot be ruled out.");

  let check: AnchorCheck | null = null;
  if (anchors.length) {
    check = await verifyAnchors(entries, anchors);
    for (const r of check.results.filter((x) => !x.ok)) problems.push(`Timestamp receipt ${r.batchId} does not match the evidence: ${r.reason}`);
    if (check.endsBeforeReceipts) problems.push(cutOffMessage(check));
  }
  return { ok: problems.length === 0, problems, chain, anchors: check };
}
