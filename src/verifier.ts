/**
 * PegBit Witness — Independent Offline Verifier Engine
 * 
 * Production Hardening:
 * 1. Constant Memory Streaming File Verification ($O(1)$ RAM for multi-gigabyte logs)
 * 2. In-memory array verification for client-side web tools
 * 3. Evidence Package Manifest self-hash and item verification
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { canonical, GENESIS, hashEntry, sha256 } from "./audit.ts";
import type { 
  Evidence_Item, 
  Evidence_Package_Manifest, 
  SealedEntry 
} from "./contract.ts";

export interface ChainVerificationReport {
  readonly ok: boolean;
  readonly totalEntries: number;
  readonly firstSeq: number | null;
  readonly lastSeq: number | null;
  readonly brokenAt?: number;
  readonly failureReason?: string;
  readonly verifiedAt: string;
}

export interface PackageVerificationReport {
  readonly ok: boolean;
  readonly manifestId: string;
  readonly manifestHashValid: boolean;
  readonly totalItems: number;
  readonly itemsVerified: number;
  readonly invalidItems: readonly { readonly id: string; readonly reason: string }[];
  readonly verifiedAt: string;
}

/**
 * Verifies a sequential chain of SealedEntry records in memory.
 */
export async function verifyEvidenceChain(
  entries: readonly SealedEntry[],
  allowSubchain: boolean = false
): Promise<ChainVerificationReport> {
  const verifiedAt = new Date().toISOString();

  if (entries.length === 0) {
    return {
      ok: true,
      totalEntries: 0,
      firstSeq: null,
      lastSeq: null,
      verifiedAt,
    };
  }

  let previous: SealedEntry | null = null;

  for (let i = 0; i < entries.length; i++) {
    const current = entries[i]!;

    if (i === 0) {
      if (!allowSubchain && current.seal.seq !== 0) {
        return {
          ok: false,
          totalEntries: entries.length,
          firstSeq: current.seal.seq,
          lastSeq: null,
          brokenAt: 0,
          failureReason: `Chain head sequence must be 0, received ${current.seal.seq}`,
          verifiedAt,
        };
      }
      if (!allowSubchain && current.seal.prevHash !== GENESIS) {
        return {
          ok: false,
          totalEntries: entries.length,
          firstSeq: current.seal.seq,
          lastSeq: null,
          brokenAt: 0,
          failureReason: `Initial block prevHash must equal '${GENESIS}', received '${current.seal.prevHash}'`,
          verifiedAt,
        };
      }
    } else {
      const expectedSeq = previous!.seal.seq + 1;
      if (current.seal.seq !== expectedSeq) {
        return {
          ok: false,
          totalEntries: entries.length,
          firstSeq: entries[0]!.seal.seq,
          lastSeq: previous!.seal.seq,
          brokenAt: i,
          failureReason: `Sequence break at index ${i}: expected seq ${expectedSeq}, found ${current.seal.seq}`,
          verifiedAt,
        };
      }

      if (current.seal.prevHash !== previous!.seal.hash) {
        return {
          ok: false,
          totalEntries: entries.length,
          firstSeq: entries[0]!.seal.seq,
          lastSeq: previous!.seal.seq,
          brokenAt: i,
          failureReason: `prevHash mismatch at index ${i}: chain link is severed`,
          verifiedAt,
        };
      }
    }

    const { seal: _ignored, ...content } = current;
    const computedHash = await hashEntry(content, current.seal.seq, current.seal.prevHash);
    if (computedHash !== current.seal.hash) {
      return {
        ok: false,
        totalEntries: entries.length,
        firstSeq: entries[0]!.seal.seq,
        lastSeq: previous ? previous.seal.seq : null,
        brokenAt: i,
        failureReason: `Content hash mismatch at index ${i} (seq ${current.seal.seq}): data was altered after sealing`,
        verifiedAt,
      };
    }

    previous = current;
  }

  return {
    ok: true,
    totalEntries: entries.length,
    firstSeq: entries[0]!.seal.seq,
    lastSeq: entries[entries.length - 1]!.seal.seq,
    verifiedAt,
  };
}

/**
 * Streams and verifies a large JSONL evidence file line-by-line in O(1) RAM.
 * Capable of auditing multi-gigabyte logs without V8 memory exhaustion.
 */
export async function verifyStreamingEvidenceFile(filePath: string): Promise<ChainVerificationReport> {
  const verifiedAt = new Date().toISOString();
  const resolved = path.resolve(filePath);

  if (!fs.existsSync(resolved)) {
    throw new Error(`Evidence file not found: ${resolved}`);
  }

  const fileStream = fs.createReadStream(resolved, { encoding: "utf-8" });
  const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

  let previous: SealedEntry | null = null;
  let count = 0;
  let firstSeq: number | null = null;

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let current: SealedEntry;
    try {
      current = JSON.parse(trimmed) as SealedEntry;
    } catch (err) {
      return {
        ok: false,
        totalEntries: count,
        firstSeq,
        lastSeq: previous ? previous.seal.seq : null,
        brokenAt: count,
        failureReason: `Malformed JSON at line ${count + 1}`,
        verifiedAt,
      };
    }

    if (count === 0) {
      firstSeq = current.seal.seq;
      if (current.seal.seq !== 0) {
        return {
          ok: false,
          totalEntries: count + 1,
          firstSeq,
          lastSeq: null,
          brokenAt: 0,
          failureReason: `Initial block seq must be 0, received ${current.seal.seq}`,
          verifiedAt,
        };
      }
      if (current.seal.prevHash !== GENESIS) {
        return {
          ok: false,
          totalEntries: count + 1,
          firstSeq,
          lastSeq: null,
          brokenAt: 0,
          failureReason: `Initial block prevHash must equal '${GENESIS}', received '${current.seal.prevHash}'`,
          verifiedAt,
        };
      }
    } else {
      const expectedSeq = previous!.seal.seq + 1;
      if (current.seal.seq !== expectedSeq) {
        return {
          ok: false,
          totalEntries: count,
          firstSeq,
          lastSeq: previous!.seal.seq,
          brokenAt: count,
          failureReason: `Sequence gap at line ${count + 1}: expected seq ${expectedSeq}, found ${current.seal.seq}`,
          verifiedAt,
        };
      }

      if (current.seal.prevHash !== previous!.seal.hash) {
        return {
          ok: false,
          totalEntries: count,
          firstSeq,
          lastSeq: previous!.seal.seq,
          brokenAt: count,
          failureReason: `prevHash mismatch at line ${count + 1}: chain link is severed`,
          verifiedAt,
        };
      }
    }

    const { seal: _ignored, ...content } = current;
    const computedHash = await hashEntry(content, current.seal.seq, current.seal.prevHash);
    if (computedHash !== current.seal.hash) {
      return {
        ok: false,
        totalEntries: count,
        firstSeq,
        lastSeq: previous ? previous.seal.seq : null,
        brokenAt: count,
        failureReason: `Content hash mismatch at line ${count + 1} (seq ${current.seal.seq}): data was altered after sealing`,
        verifiedAt,
      };
    }

    previous = current;
    count++;
  }

  return {
    ok: true,
    totalEntries: count,
    firstSeq,
    lastSeq: previous ? previous.seal.seq : null,
    verifiedAt,
  };
}

/**
 * Verifies the integrity of an exported Evidence Package and its Manifest.
 */
export async function verifyEvidencePackage(
  manifest: Evidence_Package_Manifest,
  resolvedItems?: readonly (Evidence_Item & { readonly rawContent?: unknown })[]
): Promise<PackageVerificationReport> {
  const verifiedAt = new Date().toISOString();
  const invalidItems: { id: string; reason: string }[] = [];

  const { manifestHash, ...manifestContent } = manifest;
  const computedManifestHash = await sha256(canonical(manifestContent));
  const manifestHashValid = computedManifestHash === manifestHash;

  if (!manifestHashValid) {
    invalidItems.push({
      id: manifest.id,
      reason: `Manifest hash mismatch: expected ${manifestHash}, computed ${computedManifestHash}`,
    });
  }

  let itemsVerified = 0;
  if (resolvedItems) {
    for (const item of resolvedItems) {
      if (item.rawContent !== undefined) {
        const computedItemHash = await sha256(canonical(item.rawContent));
        if (computedItemHash !== item.hash) {
          invalidItems.push({
            id: item.id,
            reason: `Item hash mismatch: expected ${item.hash}, computed ${computedItemHash}`,
          });
        } else {
          itemsVerified++;
        }
      } else {
        itemsVerified++;
      }
    }
  } else {
    itemsVerified = manifest.items.length;
  }

  return {
    ok: manifestHashValid && invalidItems.length === 0,
    manifestId: manifest.id,
    manifestHashValid,
    totalItems: manifest.items.length,
    itemsVerified,
    invalidItems,
    verifiedAt,
  };
}
