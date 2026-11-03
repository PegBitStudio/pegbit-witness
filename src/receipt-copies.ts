/**
 * Copies of timestamp receipts kept off the Witness server, as they are made.
 *
 * The evidence chain and its receipts live on the server. Someone with full
 * control of that server could delete the latest receipts along with the
 * entries they cover. A copy written at once to storage that refuses changes
 * (S3 Object Lock in compliance mode, or a write-once share) keeps the proof
 * out of their reach: auditors check the evidence against those copies.
 *
 * Supported: Amazon S3 and S3-compatible stores with Object Lock (Wasabi,
 * Backblaze B2, MinIO and others), and a folder (a mounted WORM share or a
 * separate disk). Files are never overwritten.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import nodeCrypto from "node:crypto";
import path from "node:path";

export type ReceiptCopyConfig =
  | {
      readonly type: "s3";
      readonly bucket: string;
      readonly region: string;
      /** Object name prefix, e.g. "witness/". */
      readonly prefix?: string;
      /** For S3-compatible stores; default https://s3.<region>.amazonaws.com */
      readonly endpoint?: string;
      /** Days each copy is locked against deletion (Object Lock, compliance mode). Default 2555 (7 years). 0 = rely on the bucket's default. */
      readonly retainDays?: number;
    }
  | { readonly type: "folder"; readonly path: string };

export interface ReceiptCopyTarget {
  readonly name: string;
  /** Store one receipt. Resolves once it is safely written, or already there unchanged. */
  put(key: string, body: string): Promise<void>;
}

export function receiptCopyTarget(c: ReceiptCopyConfig): ReceiptCopyTarget {
  return c.type === "s3" ? s3Target(c) : folderTarget(c.path);
}

/** Where a receipt goes: one file per receipt, named by workspace and position. */
export function receiptKey(workspaceId: string, firstSeq: number, batchId: string): string {
  return `${workspaceId}/${String(firstSeq).padStart(12, "0")}-${batchId}.json`;
}

function folderTarget(dir: string): ReceiptCopyTarget {
  return {
    name: `folder ${dir}`,
    async put(key, body) {
      const file = path.join(dir, ...key.split("/"));
      await fsp.mkdir(path.dirname(file), { recursive: true });
      try {
        // "wx": create only. An existing copy is never replaced.
        await fsp.writeFile(file, body, { flag: "wx", mode: 0o444 });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        if ((await fsp.readFile(file, "utf-8")) !== body) throw new Error(`A different receipt is already stored at ${key}`);
      }
    },
  };
}

function s3Target(c: Extract<ReceiptCopyConfig, { type: "s3" }>): ReceiptCopyTarget {
  const endpoint = (c.endpoint ?? `https://s3.${c.region}.amazonaws.com`).replace(/\/$/, "");
  return {
    name: `s3://${c.bucket}/${c.prefix ?? ""}`,
    async put(key, body) {
      const accessKey = process.env.AWS_ACCESS_KEY_ID;
      const secretKey = process.env.AWS_SECRET_ACCESS_KEY;
      if (!accessKey || !secretKey) throw new Error("S3 receipt copies need AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY");
      const objectKey = `${c.prefix ?? ""}${key}`;
      const url = new URL(`${endpoint}/${c.bucket}/${objectKey.split("/").map(encodeURIComponent).join("/")}`);
      const payload = Buffer.from(body, "utf-8");
      const headers: Record<string, string> = {
        "content-type": "application/json",
        "content-md5": nodeCrypto.createHash("md5").update(payload).digest("base64"),
        // Never replace a copy: the store refuses if the name is taken.
        "if-none-match": "*",
      };
      const days = c.retainDays ?? 2555;
      if (days > 0) {
        headers["x-amz-object-lock-mode"] = "COMPLIANCE";
        headers["x-amz-object-lock-retain-until-date"] = new Date(Date.now() + days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
      }
      if (process.env.AWS_SESSION_TOKEN) headers["x-amz-security-token"] = process.env.AWS_SESSION_TOKEN;
      const signed = signV4({ method: "PUT", url, headers, payload, region: c.region, accessKey, secretKey });
      const res = await fetch(url, { method: "PUT", headers: signed, body: payload, signal: AbortSignal.timeout(15_000) });
      // 412: already stored (a retry after a lost reply). Anything else not 2xx is a failure.
      if (res.status === 412) return;
      if (!res.ok) throw new Error(`S3 refused the receipt copy (${res.status}): ${(await res.text()).slice(0, 300)}`);
    },
  };
}

/** AWS Signature Version 4 for one request. */
export function signV4(r: { method: string; url: URL; headers: Record<string, string>; payload: Buffer; region: string; accessKey: string; secretKey: string; now?: Date }): Record<string, string> {
  const now = r.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const day = amzDate.slice(0, 8);
  const payloadHash = nodeCrypto.createHash("sha256").update(r.payload).digest("hex");
  const headers: Record<string, string> = { ...r.headers, host: r.url.host, "x-amz-date": amzDate, "x-amz-content-sha256": payloadHash };
  const names = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim()]));
  const canonicalQuery = [...r.url.searchParams.entries()].sort().map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
  const canonicalRequest = [r.method, r.url.pathname, canonicalQuery, names.map((n) => `${n}:${lower[n]}\n`).join(""), names.join(";"), payloadHash].join("\n");
  const scope = `${day}/${r.region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, nodeCrypto.createHash("sha256").update(canonicalRequest).digest("hex")].join("\n");
  const hmac = (key: Buffer | string, data: string) => nodeCrypto.createHmac("sha256", key).update(data).digest();
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${r.secretKey}`, day), r.region), "s3"), "aws4_request");
  const signature = nodeCrypto.createHmac("sha256", signingKey).update(toSign).digest("hex");
  return { ...headers, authorization: `AWS4-HMAC-SHA256 Credential=${r.accessKey}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` };
}

/** Read receipt copies back from a folder (for example one synced down from S3), oldest first. */
export function readReceiptCopies(dir: string, workspaceId?: string): unknown[] {
  const root = workspaceId && fs.existsSync(path.join(dir, workspaceId)) ? path.join(dir, workspaceId) : dir;
  return fs.readdirSync(root).filter((f) => f.endsWith(".json")).sort().map((f) => JSON.parse(fs.readFileSync(path.join(root, f), "utf-8")));
}
