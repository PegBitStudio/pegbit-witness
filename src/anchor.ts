/**
 * PegBit Witness — Institutional RFC 3161 & Ed25519 Anchoring Engine
 * 
 * Tamper-evident proof:
 * 1. Asymmetric Ed25519 Digital Signatures (attributes each batch to the enterprise's key)
 * 2. RFC 3161 Hardware Security Module (HSM) Timestamp Notarization
 * 3. Immutable AnchorReceipts binding Merkle roots to an external timestamp authority
 */

import nodeCrypto from "node:crypto";
import { canonical, sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { createMerkleBatch, type MerkleBatch } from "./merkle.ts";
import { verifyTimestampToken, type TimestampCheck } from "./tsa-verify.ts";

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

/**
 * Development stand-in for a Timestamp Authority. Its token is unsigned JSON,
 * so it proves nothing to a third party; use HttpRFC3161Client in production.
 */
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
      body: buildTimeStampReq(digestHex),
    });

    if (!response.ok) {
      throw new Error(`TSA server returned HTTP ${response.status}: ${response.statusText}`);
    }

    const reply = Buffer.from(await response.arrayBuffer());
    const status = readTimeStampRespStatus(reply);
    // 0 = granted, 1 = grantedWithMods; anything else carries no token.
    if (status !== 0 && status !== 1) {
      throw new Error(`TSA refused the request (PKIStatus ${status})`);
    }
    const tokenBase64 = reply.toString("base64");

    return {
      tokenBase64,
      authorityName: this.authorityName,
      timestamp: new Date().toISOString(),
    };
  }
}

/**
 * DER-encodes an RFC 3161 TimeStampReq for a SHA-256 digest:
 * version 1, messageImprint { sha256, digest }, certReq TRUE.
 */
export function buildTimeStampReq(digestHex: string): Buffer {
  const digest = Buffer.from(digestHex, "hex");
  if (digest.length !== 32) throw new Error("RFC 3161 request expects a 32-byte SHA-256 digest");
  const sha256AlgId = Buffer.from("300d06096086480165030402010500", "hex");
  const imprint = Buffer.concat([Buffer.from([0x30, 0x31]), sha256AlgId, Buffer.from([0x04, 0x20]), digest]);
  const body = Buffer.concat([Buffer.from([0x02, 0x01, 0x01]), imprint, Buffer.from([0x01, 0x01, 0xff])]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** Reads PKIStatus from a DER TimeStampResp, or -1 if it cannot be parsed. */
export function readTimeStampRespStatus(der: Buffer): number {
  // Skips a tag and its length, returning the offset of the contents.
  const enter = (at: number): number => {
    const len = der[at + 1];
    if (len === undefined) return -1;
    return len < 0x80 ? at + 2 : at + 2 + (len & 0x7f);
  };
  if (der[0] !== 0x30) return -1;
  const statusInfo = enter(0);
  if (der[statusInfo] !== 0x30) return -1;
  const status = enter(statusInfo);
  if (der[status] !== 0x02 || der[status + 1] !== 0x01) return -1;
  return der[status + 2] ?? -1;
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
): Promise<{ ok: boolean; reason?: string; timestamp?: TimestampCheck & { trusted: boolean } }> {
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

  // 3. Recompute the Merkle root from the supplied entries. The self-hash above
  // only proves the receipt is internally consistent; this proves it covers
  // these exact entries rather than some other set of the same size.
  const recomputed = await createMerkleBatch(receipt.batchId, entries);
  if (recomputed.rootHash !== receipt.merkleRoot) {
    return { ok: false, reason: "Merkle root mismatch: the supplied entries are not the entries this receipt anchored." };
  }
  if (recomputed.firstSeq !== receipt.firstSeq || recomputed.lastSeq !== receipt.lastSeq) {
    return { ok: false, reason: `Sequence range mismatch: receipt covers ${receipt.firstSeq}-${receipt.lastSeq}, entries cover ${recomputed.firstSeq}-${recomputed.lastSeq}` };
  }

  // 4. The timestamp must be over this root. A real RFC 3161 token (DER) must
  // also carry the authority's valid signature, from a timestamping certificate
  // that chains to a trusted root: containing the right bytes is not enough.
  // The local mock token is unsigned JSON and is reported as untrusted.
  const token = Buffer.from(receipt.timestampToken, "base64");
  let timestamp: TimestampCheck & { trusted: boolean };
  if (token[0] === 0x30) {
    const check = verifyTimestampToken(receipt.timestampToken, receipt.merkleRoot);
    if (!check.ok) return { ok: false, reason: `Timestamp not genuine: ${check.reason}` };
    timestamp = { ...check, trusted: true };
  } else {
    if (!token.includes(Buffer.from(receipt.merkleRoot, "utf-8"))) {
      return { ok: false, reason: "Timestamp token does not reference this Merkle root." };
    }
    timestamp = { ok: true, trusted: false, reason: "Local development timestamp: unsigned, not proof to a third party" };
  }

  // 5. Verify enterprise signature if present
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

  return { ok: true, timestamp };
}
