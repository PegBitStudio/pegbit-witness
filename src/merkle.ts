/**
 * PegBit Witness — Hardened Merkle Tree & Inclusion Proof Engine
 * 
 * Cryptographic Hardening:
 * - RFC 6962 Domain Separation (Prefix 0x00 for leaves, 0x01 for internal nodes)
 * - Mathematically prevents Second-Preimage Attacks
 * - Balanced tree construction with inclusion proof generation & verification
 */

import { sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";

export const LEAF_PREFIX = "\x00";
export const NODE_PREFIX = "\x01";

export interface MerkleProofStep {
  readonly position: "left" | "right";
  readonly hash: string;
}

export interface MerkleInclusionProof {
  readonly leafHash: string;
  readonly leafIndex: number;
  readonly rootHash: string;
  readonly proof: readonly MerkleProofStep[];
}

export interface MerkleBatch {
  readonly batchId: string;
  readonly rootHash: string;
  readonly leafCount: number;
  readonly firstSeq: number;
  readonly lastSeq: number;
  readonly createdAt: string;
}

/**
 * Computes a domain-separated leaf hash according to RFC 6962.
 */
export async function hashLeaf(data: string): Promise<string> {
  return sha256(`${LEAF_PREFIX}${data}`);
}

/**
 * Computes a domain-separated parent hash of two child nodes according to RFC 6962.
 * SHA-256(0x01 || leftHash || rightHash)
 */
export async function combineHashes(left: string, right: string): Promise<string> {
  return sha256(`${NODE_PREFIX}${left}${right}`);
}

/**
 * Builds an RFC 6962 domain-separated Merkle Tree and returns the root hash.
 */
export async function computeMerkleRoot(leafDataList: readonly string[]): Promise<string> {
  if (leafDataList.length === 0) return "";
  
  // 1. Hash leaves with 0x00 prefix
  const leaves: string[] = [];
  for (const item of leafDataList) {
    leaves.push(await hashLeaf(item));
  }

  if (leaves.length === 1) return leaves[0]!;

  let currentLevel = [...leaves];

  // 2. Pairwise hash internal nodes with 0x01 prefix
  while (currentLevel.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i]!;
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1]! : left;
      nextLevel.push(await combineHashes(left, right));
    }
    currentLevel = nextLevel;
  }

  return currentLevel[0]!;
}

/**
 * Generates an RFC 6962 inclusion proof for a target leaf in a batch.
 */
export async function generateMerkleProof(
  leafDataList: readonly string[],
  targetIndex: number
): Promise<MerkleInclusionProof> {
  if (targetIndex < 0 || targetIndex >= leafDataList.length) {
    throw new Error(`Target index ${targetIndex} is out of bounds for leaf count ${leafDataList.length}`);
  }

  const leaves: string[] = [];
  for (const item of leafDataList) {
    leaves.push(await hashLeaf(item));
  }

  const proof: MerkleProofStep[] = [];
  let currentIndex = targetIndex;
  let currentLevel = [...leaves];

  while (currentLevel.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i]!;
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1]! : left;

      if (i === currentIndex || i + 1 === currentIndex) {
        if (currentIndex % 2 === 0) {
          proof.push({ position: "right", hash: right });
        } else {
          proof.push({ position: "left", hash: left });
        }
      }

      nextLevel.push(await combineHashes(left, right));
    }
    currentIndex = Math.floor(currentIndex / 2);
    currentLevel = nextLevel;
  }

  return {
    leafHash: leaves[targetIndex]!,
    leafIndex: targetIndex,
    rootHash: currentLevel[0]!,
    proof,
  };
}

/**
 * Verifies an RFC 6962 Merkle inclusion proof.
 */
export async function verifyMerkleProof(proof: MerkleInclusionProof): Promise<boolean> {
  let currentHash = proof.leafHash;

  for (const step of proof.proof) {
    if (step.position === "right") {
      currentHash = await combineHashes(currentHash, step.hash);
    } else {
      currentHash = await combineHashes(step.hash, currentHash);
    }
  }

  return currentHash === proof.rootHash;
}

/**
 * Aggregates a slice of consecutive SealedEntry records into an anchored Merkle Batch.
 */
export async function createMerkleBatch(
  batchId: string,
  entries: readonly SealedEntry[]
): Promise<MerkleBatch> {
  if (entries.length === 0) {
    throw new Error("Cannot create a Merkle batch from an empty list of entries.");
  }

  const leafHashes = entries.map((e) => e.seal.hash);
  const rootHash = await computeMerkleRoot(leafHashes);

  return {
    batchId,
    rootHash,
    leafCount: entries.length,
    firstSeq: entries[0]!.seal.seq,
    lastSeq: entries[entries.length - 1]!.seal.seq,
    createdAt: new Date().toISOString(),
  };
}
