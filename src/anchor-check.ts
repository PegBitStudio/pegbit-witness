/**
 * Checking an evidence file against its timestamp receipts ("anchors").
 *
 * The hash chain alone proves nothing was edited, removed or reordered INSIDE the file. It cannot show
 * that the ending was cut off, or that the whole file was re-sealed. The timestamp receipts can: each one
 * fixes a batch of entries to a time, and the receipts chain to each other.
 */
import fs from "node:fs";
import type { SealedEntry } from "./contract.ts";
import { canonical, sha256 } from "./audit.ts";
import { verifyAnchorReceipt, type AnchorReceipt } from "./anchor.ts";

export type AnchorLine = { receipt: AnchorReceipt; prevRecordHash: string; recordHash: string; publicTsa: boolean };

export function readAnchorLines(anchorsPath: string): AnchorLine[] {
  return fs.readFileSync(anchorsPath, "utf-8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as AnchorLine);
}

export interface AnchorCheck {
  readonly results: readonly { batchId: string; ok: boolean; reason?: string; timestamp?: { trusted: boolean; authority?: string; root?: string } }[];
  /** Entries at the end that no receipt covers yet (normal for the newest few seconds or minutes). */
  readonly unanchored: number;
  /** The last entry number in the evidence, and the last one any receipt covers. */
  readonly evidenceLastSeq: number;
  readonly receiptsLastSeq: number;
  /** True when receipts cover entries beyond the end of the file: the ending was cut off. */
  readonly endsBeforeReceipts: boolean;
}

/** Checks each receipt against the entries it covers, and that no receipt was removed or edited. */
export async function verifyAnchors(entries: readonly SealedEntry[], anchors: readonly AnchorLine[]): Promise<AnchorCheck> {
  const bySeq = new Map(entries.map((e) => [e.seal.seq, e]));
  const results: { batchId: string; ok: boolean; reason?: string; timestamp?: { trusted: boolean; authority?: string; root?: string } }[] = [];
  let prev = "genesis";
  for (const a of anchors) {
    const linkOk = a.prevRecordHash === prev && a.recordHash === (await sha256(canonical({ receipt: a.receipt, prevRecordHash: a.prevRecordHash, publicTsa: a.publicTsa })));
    const covered: SealedEntry[] = [];
    for (let s = a.receipt.firstSeq; s <= a.receipt.lastSeq; s++) { const e = bySeq.get(s); if (e) covered.push(e); }
    const check = linkOk ? await verifyAnchorReceipt(a.receipt, covered) : { ok: false, reason: "Receipt chain broken: a receipt was removed or edited" };
    results.push({ batchId: a.receipt.batchId, ...check });
    prev = a.recordHash;
  }
  const receiptsLastSeq = anchors.length ? anchors[anchors.length - 1]!.receipt.lastSeq : -1;
  const evidenceLastSeq = entries.length ? entries[entries.length - 1]!.seal.seq : -1;
  return { results, unanchored: Math.max(0, evidenceLastSeq - receiptsLastSeq), evidenceLastSeq, receiptsLastSeq, endsBeforeReceipts: receiptsLastSeq > evidenceLastSeq };
}

/** The plain-English reason for a cut-off ending. */
export function cutOffMessage(check: Pick<AnchorCheck, "evidenceLastSeq" | "receiptsLastSeq">): string {
  return `The evidence file ends at entry ${check.evidenceLastSeq}, but timestamp receipts cover entries up to ${check.receiptsLastSeq}. The ending of this file has been cut off.`;
}
