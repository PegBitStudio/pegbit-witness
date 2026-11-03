/**
 * Checking an RFC 3161 timestamp properly: not only that it names our Merkle
 * root, but that the time authority really signed it, with a certificate
 * issued for timestamping that chains to a root the operating world trusts.
 *
 * Without this, someone with full control of the server could write a fake
 * "timestamp" that merely contains the right bytes. With it, a stamp can only
 * come from the authority (DigiCert, Sectigo, GlobalSign…) at the time it says.
 *
 * WHAT THIS DOES NOT CLAIM
 *
 * Certificate revocation is not checked online (no OCSP/CRL fetch), and a
 * certificate's validity is judged at the stamp's own time, the usual rule
 * for long-term timestamp validation.
 */

import nodeCrypto from "node:crypto";
import tls from "node:tls";

interface Node { tag: number; header: number; start: number; end: number; content: Buffer; raw: Buffer }

/** One DER element at `at`: its tag, where its contents start and end. */
function read(buf: Buffer, at: number): Node {
  const tag = buf[at]!;
  let len = buf[at + 1]!;
  let header = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("Unsupported DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[at + 2 + i]!;
    header = 2 + n;
  }
  const start = at + header;
  const end = start + len;
  if (end > buf.length) throw new Error("DER element runs past the end of the token");
  return { tag, header, start, end, content: buf.subarray(start, end), raw: buf.subarray(at, end) };
}

function children(n: Node): Node[] {
  const out: Node[] = [];
  for (let at = 0; at < n.content.length;) {
    const c = read(n.content, at);
    out.push(c);
    at = c.end;
  }
  return out;
}

function oid(n: Node): string {
  const b = n.content;
  const parts = [Math.floor(b[0]! / 40), b[0]! % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i]! & 0x7f);
    if (!(b[i]! & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}

const OID = {
  signedData: "1.2.840.113549.1.7.2",
  tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
  timeStamping: "1.3.6.1.5.5.7.3.8",
};
const DIGEST: Record<string, string> = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};
/** Signature algorithm → hash, for algorithms that name their own hash. */
const SIG_HASH: Record<string, string> = {
  "1.2.840.113549.1.1.5": "sha1",
  "1.2.840.113549.1.1.11": "sha256",
  "1.2.840.113549.1.1.12": "sha384",
  "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512",
};

export interface TimestampCheck {
  readonly ok: boolean;
  readonly reason?: string;
  /** The time the authority vouches for. */
  readonly genTime?: string;
  /** Who signed it, from the signing certificate. */
  readonly authority?: string;
  readonly serial?: string;
  /** The trusted root the signing certificate chains to. */
  readonly root?: string;
}

let trustedRoots: nodeCrypto.X509Certificate[] | undefined;
function roots(): nodeCrypto.X509Certificate[] {
  trustedRoots ??= tls.rootCertificates.flatMap((pem) => { try { return [new nodeCrypto.X509Certificate(pem)]; } catch { return []; } });
  return trustedRoots;
}

function generalizedTime(n: Node): Date {
  const s = n.content.toString("ascii");
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/.exec(s);
  if (!m) throw new Error(`Unreadable timestamp time ${s}`);
  return new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] ?? ""}Z`);
}

function cn(dn: string): string {
  return /(?:^|\n)CN=([^\n]+)/.exec(dn)?.[1] ?? dn.split("\n").pop() ?? dn;
}

/**
 * Verify a stored RFC 3161 reply (TimeStampResp) or bare token (ContentInfo)
 * over a SHA-256 digest given as hex.
 */
export function verifyTimestampToken(tokenBase64: string, digestHex: string, extraRoots: readonly nodeCrypto.X509Certificate[] = []): TimestampCheck {
  try {
    const der = Buffer.from(tokenBase64, "base64");
    let top = read(der, 0);
    // A full reply is SEQUENCE { status, token }; a bare token starts with the signedData OID.
    let parts = children(top);
    if (parts[0]?.tag === 0x30 && parts[1]?.tag === 0x30) {
      top = parts[1]!;
      parts = children(top);
    }
    if (parts[0]?.tag !== 0x06 || oid(parts[0]) !== OID.signedData) return { ok: false, reason: "Not a signed timestamp token" };
    // [0] EXPLICIT wraps the SignedData.
    const signedData = children(parts[1]!)[0]!;
    const sd = children(signedData);
    const encap = sd.find((c, i) => i >= 2 && c.tag === 0x30)!;
    const [eType, eWrap] = children(encap);
    if (!eType || oid(eType) !== OID.tstInfo || !eWrap) return { ok: false, reason: "The token does not carry timestamp information" };
    const tstDer = children(eWrap)[0]!.content;

    // What was stamped, and when.
    const tst = children(read(tstDer, 0));
    const imprint = children(tst[2]!);
    const imprintAlg = DIGEST[oid(children(imprint[0]!)[0]!)];
    const hashed = imprint[1]!.content;
    if (imprintAlg !== "sha256" || !hashed.equals(Buffer.from(digestHex, "hex"))) return { ok: false, reason: "The timestamp is for different data than this receipt's Merkle root" };
    const serial = tst[3]!.content.toString("hex");
    const genTime = generalizedTime(tst[4]!);

    // The signer, the certificates and the signature.
    const certsNode = sd.find((c) => c.tag === 0xa0);
    const certs = certsNode ? children(certsNode).filter((c) => c.tag === 0x30).map((c) => new nodeCrypto.X509Certificate(c.raw)) : [];
    const signerInfo = children(sd[sd.length - 1]!)[0];
    if (!signerInfo) return { ok: false, reason: "The token has no signature" };
    const si = children(signerInfo);
    const digestAlg = DIGEST[oid(children(si[2]!)[0]!)];
    const attrsNode = si.find((c) => c.tag === 0xa0);
    if (!digestAlg || !attrsNode) return { ok: false, reason: "The token's signature is in a form Witness does not check" };
    const sigAlgNode = si[si.indexOf(attrsNode) + 1]!;
    const sigAlg = oid(children(sigAlgNode)[0]!);
    const signature = si[si.indexOf(attrsNode) + 2]!.content;

    // The signed attributes must bind the signature to this exact timestamp information.
    const attrs = new Map(children(attrsNode).map((a) => { const [t, v] = children(a); return [oid(t!), children(v!)[0]!] as const; }));
    if (attrs.get(OID.contentType) && oid(attrs.get(OID.contentType)!) !== OID.tstInfo) return { ok: false, reason: "The signature is not over timestamp information" };
    const md = attrs.get(OID.messageDigest);
    if (!md || !md.content.equals(nodeCrypto.createHash(digestAlg).update(tstDer).digest())) return { ok: false, reason: "The signature does not cover this timestamp information" };

    // The signature is over the attributes re-encoded as a SET.
    const signedBytes = Buffer.concat([Buffer.from([0x31]), attrsNode.raw.subarray(1)]);
    const hash = SIG_HASH[sigAlg] ?? (sigAlg === "1.2.840.113549.1.1.1" || sigAlg === "1.2.840.10045.2.1" ? digestAlg : undefined);
    if (!hash) return { ok: false, reason: `The token is signed with an algorithm Witness does not check (${sigAlg})` };
    const signer = certs.find((c) => {
      try {
        return nodeCrypto.verify(hash, signedBytes, c.publicKey.asymmetricKeyType === "ec" ? { key: c.publicKey, dsaEncoding: "der" } : c.publicKey, signature);
      } catch { return false; }
    });
    if (!signer) return { ok: false, reason: "The timestamp's signature does not match any certificate it carries" };

    // If the signer named its certificate by hash, it must be this one.
    const sc = attrs.get(OID.signingCertificateV2) ?? attrs.get(OID.signingCertificate);
    if (sc) {
      const essId = children(children(sc)[0]!)[0]!;
      const fields = children(essId);
      const v2 = attrs.has(OID.signingCertificateV2);
      const alg = v2 && fields[0]!.tag === 0x30 ? DIGEST[oid(children(fields[0]!)[0]!)] ?? "sha256" : v2 ? "sha256" : "sha1";
      const certHash = (v2 && fields[0]!.tag === 0x30 ? fields[1]! : fields[0]!).content;
      if (!certHash.equals(nodeCrypto.createHash(alg).update(signer.raw).digest())) return { ok: false, reason: "The token names a different signing certificate than the one that signed it" };
    }

    // The certificate must be for timestamping, valid at the stamp's time, and chain to a trusted root.
    if (!(signer.keyUsage ?? []).includes(OID.timeStamping)) return { ok: false, reason: "The signing certificate is not issued for timestamping" };
    const pool = [...certs, ...extraRoots];
    const trusted = [...roots(), ...extraRoots];
    let cert = signer;
    for (let depth = 0; depth < 6; depth++) {
      if (genTime < new Date(cert.validFrom) || genTime > new Date(cert.validTo)) return { ok: false, reason: `Certificate "${cn(cert.subject)}" was not valid at the stamp's time` };
      const root = trusted.find((r) => r.fingerprint256 === cert.fingerprint256 || (cert.checkIssued(r) && cert.verify(r.publicKey)));
      if (root) return { ok: true, genTime: genTime.toISOString(), authority: cn(signer.subject), serial, root: cn(root.subject) };
      const issuer = pool.find((c) => c !== cert && cert.checkIssued(c) && cert.verify(c.publicKey));
      if (!issuer) return { ok: false, reason: `Certificate "${cn(cert.subject)}" does not chain to a trusted root` };
      cert = issuer;
    }
    return { ok: false, reason: "The certificate chain is too long" };
  } catch (err) {
    return { ok: false, reason: `The timestamp token could not be read: ${(err as Error).message}` };
  }
}
