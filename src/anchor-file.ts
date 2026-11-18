/**
 * Timestamping an evidence FILE, with no server: the command line and the workstation sentinel.
 *
 * Writes receipts to anchors.jsonl in the same chained format the server uses, so `witness verify` and
 * evidence bundles treat them alike. Unlike the server it never quietly falls back to a development
 * timestamp: if the public time authority cannot be reached it says so and writes nothing, because a
 * receipt that is not a genuine third-party timestamp must never be mistaken for one.
 */
import fs from "node:fs";
import path from "node:path";
import { anchorBatch, HttpRFC3161Client, LocalMockTSA, type TimestampAuthorityClient } from "./anchor.ts";
import { canonical, sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { readAnchorLines, verifyAnchors, type AnchorLine } from "./anchor-check.ts";
import { verifyEvidenceChain } from "./verifier.ts";

export const DEFAULT_TSA_URL = "http://timestamp.digicert.com";

export interface AnchorFileOptions {
  readonly evidencePath: string;
  /** Default: anchors.jsonl beside the evidence file. */
  readonly anchorsPath?: string;
  /** A local development timestamp (no network). Not proof to a third party. */
  readonly offline?: boolean;
  readonly tsaUrl?: string;
  /** For tests. */
  readonly tsa?: TimestampAuthorityClient;
}

export interface AnchorFileResult {
  /** The receipt written, or null when every entry already has one. */
  readonly record: AnchorLine | null;
  readonly anchorsPath: string;
  /** True when the receipt came from a real, independent time authority. */
  readonly genuine: boolean;
  readonly entries: number;
}

function readEntries(evidencePath: string): SealedEntry[] {
  if (!fs.existsSync(evidencePath)) throw new Error(`Evidence file not found: ${evidencePath}`);
  const out: SealedEntry[] = [];
  for (const line of fs.readFileSync(evidencePath, "utf-8").split("\n")) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line) as SealedEntry); } catch { /* a torn last line is handled by the verifier */ }
  }
  return out;
}

export async function anchorEvidenceFile(opts: AnchorFileOptions): Promise<AnchorFileResult> {
  const evidencePath = path.resolve(opts.evidencePath);
  const anchorsPath = path.resolve(opts.anchorsPath ?? path.join(path.dirname(evidencePath), "anchors.jsonl"));
  const entries = readEntries(evidencePath);

  // Never timestamp a chain that is already broken: the receipt would make the damage look sealed in.
  const chain = await verifyEvidenceChain(entries);
  if (!chain.ok) throw new Error(`Refusing to timestamp a broken chain (entry ${chain.brokenAt}: ${chain.failureReason}).`);

  const existing = fs.existsSync(anchorsPath) ? readAnchorLines(anchorsPath) : [];
  if (existing.length) {
    const check = await verifyAnchors(entries, existing);
    const bad = check.results.find((r) => !r.ok);
    if (bad) throw new Error(`Refusing to add to receipts that do not match this evidence (${bad.batchId}: ${bad.reason}).`);
    if (check.endsBeforeReceipts) throw new Error("Refusing to add to receipts that cover entries beyond the end of this file: the ending was cut off.");
  }

  const last = existing[existing.length - 1];
  const fromSeq = last ? last.receipt.lastSeq + 1 : 0;
  const fresh = entries.filter((e) => e.seal.seq >= fromSeq);
  if (fresh.length === 0) return { record: null, anchorsPath, genuine: false, entries: 0 };

  const tsa: TimestampAuthorityClient = opts.tsa ?? (opts.offline ? new LocalMockTSA("PegBit Local Dev TSA (mock)") : new HttpRFC3161Client(opts.tsaUrl ?? DEFAULT_TSA_URL, "DigiCert Public TSA (RFC 3161)"));
  const genuine = !opts.offline && !(tsa instanceof LocalMockTSA);
  const batchId = `batch_${String(fromSeq).padStart(6, "0")}_${fresh[fresh.length - 1]!.seal.seq}`;
  const anchored = await anchorBatch(batchId, fresh, tsa); // throws if the time authority cannot be reached: nothing is written

  const prevRecordHash = last ? last.recordHash : "genesis";
  const recordHash = await sha256(canonical({ receipt: anchored.receipt, prevRecordHash, publicTsa: genuine }));
  const record: AnchorLine = { receipt: anchored.receipt, prevRecordHash, recordHash, publicTsa: genuine };
  fs.mkdirSync(path.dirname(anchorsPath), { recursive: true });
  fs.appendFileSync(anchorsPath, JSON.stringify(record) + "\n", "utf-8");
  return { record, anchorsPath, genuine, entries: fresh.length };
}
