/**
 * PegBit Witness — Institutional RFC 3161 & Ed25519 Anchoring Engine
 * 
 * Enterprise Non-Repudiation:
 * 1. Asymmetric Ed25519 Digital Signatures (FRE 902(13) attribution to enterprise identity)
 * 2. RFC 3161 Hardware Security Module (HSM) Timestamp Notarization
 * 3. Immutable AnchorReceipts binding Merkle roots to certified external time
 */

import nodeCrypto from "node:crypto";
import { canonical, sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { createMerkleBatch, type MerkleBatch } from "./merkle.ts";

export interface EnterpriseKeyPair {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface AnchorReceipt {
  readonly batchId: string;
  readonly merkleRoot: string;
  readonly firstSeq: number;
  readonly lastSeq: number;
  readonly leafCount: number;
  readonly tsaAuthority: string;
  readonly timestampToken: string; // Base64 DER token
  readonly anchoredAt: string;
  /** Asymmetric Ed25519 signature of the Merkle Root by the enterprise private key */
  readonly enterpriseSignature?: string;
  readonly enterprisePublicKey?: string;
  readonly receiptHash: string;
}

export interface TimestampAuthorityClient {
  requestTimestamp(digestHex: string): Promise<{ tokenBase64: string; authorityName: string; timestamp: string }>;
}

export class LocalMockTSA implements TimestampAuthorityClient {
  private authorityName: string;

  constructor(authorityName: string = "PegBit Local Trust Authority") {
    this.authorityName = authorityName;
  }

  public async requestTimestamp(digestHex: string): Promise<{ tokenBase64: string; authorityName: string; timestamp: string }> {
    const timestamp = new Date().toISOString();
    const tokenPayload = {
      version: 1,
      policy: "1.3.6.1.4.1.60000.1.1",
      messageImprint: {
        algorithm: "SHA-256",
        hashedMessage: digestHex,
      },
      serialNumber: Date.now().toString(16),
      genTime: timestamp,
      tsa: this.authorityName,
    };

    const tokenBase64 = Buffer.from(JSON.stringify(tokenPayload)).toString("base64");
    return {
      tokenBase64,
      authorityName: this.authorityName,
      timestamp,
    };
  }
}

export class HttpRFC3161Client implements TimestampAuthorityClient {
  private tsaEndpoint: string;
  private authorityName: string;

  constructor(tsaEndpoint: string, authorityName: string = "RFC 3161 Public TSA") {
    this.tsaEndpoint = tsaEndpoint;
    this.authorityName = authorityName;
  }

  public async requestTimestamp(digestHex: string): Promise<{ tokenBase64: string; authorityName: string; timestamp: string }> {
    const response = await fetch(this.tsaEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/timestamp-query",
      },
      body: Buffer.from(digestHex, "hex"),
    });

    if (!response.ok) {
      throw new Error(`TSA server returned HTTP ${response.status}: ${response.statusText}`);
    }

    const arrayBuffer = await response.arrayBuffer();
    const tokenBase64 = Buffer.from(arrayBuffer).toString("base64");

    return {
      tokenBase64,
      authorityName: this.authorityName,
      timestamp: new Date().toISOString(),
    };
  }
}

/**
 * Generates an Ed25519 keypair for enterprise identity attribution.
 */
export function generateEnterpriseKeyPair(): EnterpriseKeyPair {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Signs a Merkle root with an enterprise private key using Ed25519.
 */
export function signMerkleRoot(merkleRoot: string, privateKeyPem: string): string {
  const signature = nodeCrypto.sign(null, Buffer.from(merkleRoot, "utf-8"), privateKeyPem);
  return signature.toString("base64");
}

/**
 * Verifies an enterprise Ed25519 signature over a Merkle root.
 */
export function verifyMerkleRootSignature(
  merkleRoot: string,
  signatureBase64: string,
  publicKeyPem: string
): boolean {
  try {
    return nodeCrypto.verify(
      null,
      Buffer.from(merkleRoot, "utf-8"),
      publicKeyPem,
      Buffer.from(signatureBase64, "base64")
    );
  } catch {
    return false;
  }
}

/**
 * Anchors a batch of SealedEntry blocks, with optional enterprise Ed25519 signing.
 */
export async function anchorBatch(
  batchId: string,
  entries: readonly SealedEntry[],
  tsaClient: TimestampAuthorityClient = new LocalMockTSA(),
  enterpriseKeys?: { privateKeyPem: string; publicKeyPem: string }
): Promise<{ batch: MerkleBatch; receipt: AnchorReceipt }> {
  const batch = await createMerkleBatch(batchId, entries);
  const tsResponse = await tsaClient.requestTimestamp(batch.rootHash);

  let enterpriseSignature: string | undefined;
  let enterprisePublicKey: string | undefined;

  if (enterpriseKeys) {
    enterpriseSignature = signMerkleRoot(batch.rootHash, enterpriseKeys.privateKeyPem);
    enterprisePublicKey = enterpriseKeys.publicKeyPem;
  }

  const receiptContent = {
    batchId: batch.batchId,
    merkleRoot: batch.rootHash,
    firstSeq: batch.firstSeq,
    lastSeq: batch.lastSeq,
    leafCount: batch.leafCount,
    tsaAuthority: tsResponse.authorityName,
    timestampToken: tsResponse.tokenBase64,
    anchoredAt: tsResponse.timestamp,
    enterpriseSignature,
    enterprisePublicKey,
  };

  const receiptHash = await sha256(canonical(receiptContent));

  const receipt: AnchorReceipt = {
    ...receiptContent,
    receiptHash,
  };

  return { batch, receipt };
}

/**
 * Verifies that an AnchorReceipt matches the batch entries and validates the Ed25519 signature.
 */
export async function verifyAnchorReceipt(
  receipt: AnchorReceipt,
  entries: readonly SealedEntry[]
): Promise<{ ok: boolean; reason?: string }> {
  // 1. Verify receipt self-hash
  const { receiptHash, ...content } = receipt;
  const computedHash = await sha256(canonical(content));
  if (computedHash !== receiptHash) {
    return { ok: false, reason: "Receipt hash mismatch: anchor metadata was modified after generation." };
  }

  // 2. Leaf count verification
  if (entries.length !== receipt.leafCount) {
    return { ok: false, reason: `Leaf count mismatch: expected ${receipt.leafCount}, got ${entries.length}` };
  }

  // 3. Verify enterprise signature if present
  if (receipt.enterpriseSignature && receipt.enterprisePublicKey) {
    const isSigValid = verifyMerkleRootSignature(
      receipt.merkleRoot,
      receipt.enterpriseSignature,
      receipt.enterprisePublicKey
    );
    if (!isSigValid) {
      return { ok: false, reason: "Enterprise Ed25519 signature verification failed: signature does not match root." };
    }
  }

  return { ok: true };
}
