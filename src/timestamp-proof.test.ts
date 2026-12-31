import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { verifyAnchorReceipt, type AnchorReceipt } from "./anchor.ts";
import { canonical, GENESIS, hashEntry, sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { receiptCopyTarget, signV4 } from "./receipt-copies.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";
import { verifyTimestampToken } from "./tsa-verify.ts";

// A real DigiCert RFC 3161 stamp from a demo run, with the 49 entries it covers.
const sampleDir = path.resolve("console/sample");
const anchorLine = JSON.parse(fs.readFileSync(path.join(sampleDir, "anchors.jsonl"), "utf-8").trim().split("\n")[0]!) as { receipt: AnchorReceipt };
const receipt = anchorLine.receipt;
const entries = fs.readFileSync(path.join(sampleDir, "evidence.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l) as SealedEntry);

describe("Checking the time authority's signature", () => {
  it("accepts a genuine DigiCert stamp and says who signed it, when, and under which root", () => {
    const expected = JSON.parse(fs.readFileSync("docs/vectors/console-sample.json", "utf8"));
    const r = verifyTimestampToken(receipt.timestampToken, receipt.merkleRoot);
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual({ genTime: r.genTime, authority: r.authority, root: r.root }, expected.timestamp);
  });

  it("refuses the same stamp for different records", () => {
    const r = verifyTimestampToken(receipt.timestampToken, "ab".repeat(32));
    assert.equal(r.ok, false);
    assert.match(r.reason!, /different data/);
  });

  it("refuses a stamp whose time was edited", () => {
    const der = Buffer.from(receipt.timestampToken, "base64");
    // The stamp's time is a GeneralizedTime (tag 0x18) inside the signed timestamp information.
    const at = der.indexOf(Buffer.from([0x18, 0x0f]));
    assert.ok(at > 0);
    const edited = Buffer.from(der);
    edited[at + 2 + 3] = edited[at + 2 + 3] === 0x35 ? 0x34 : 0x35; // change the year's last digit
    const r = verifyTimestampToken(edited.toString("base64"), receipt.merkleRoot);
    assert.equal(r.ok, false);
    assert.match(r.reason!, /does not cover this timestamp/);
  });

  it("refuses a stamp whose signature was altered", () => {
    const der = Buffer.from(receipt.timestampToken, "base64");
    const edited = Buffer.from(der);
    edited[edited.length - 20] ^= 0xff;
    assert.equal(verifyTimestampToken(edited.toString("base64"), receipt.merkleRoot).ok, false);
  });

  it("refuses a fake that merely contains the right bytes, the old weakness", () => {
    const root = Buffer.from(receipt.merkleRoot, "hex");
    const fake = Buffer.concat([Buffer.from([0x30, root.length + 2, 0x04, root.length]), root]);
    assert.equal(verifyTimestampToken(fake.toString("base64"), receipt.merkleRoot).ok, false);
  });

  it("refuses a forged receipt even when the forger re-seals it consistently", async () => {
    const root = Buffer.from(receipt.merkleRoot, "hex");
    const fake = Buffer.concat([Buffer.from([0x30, root.length + 2, 0x04, root.length]), root]);
    const { receiptHash: _h, ...content } = { ...receipt, timestampToken: fake.toString("base64") };
    const forged = { ...content, receiptHash: await sha256(canonical(content)) };
    const r = await verifyAnchorReceipt(forged, entries);
    assert.equal(r.ok, false);
    assert.match(r.reason!, /Timestamp not genuine/);
  });

  it("verifies the whole receipt and reports the stamp as genuine", async () => {
    const r = await verifyAnchorReceipt(receipt, entries);
    assert.equal(r.ok, true, r.reason);
    assert.equal(r.timestamp?.trusted, true);
  });
});

describe("Receipt copies kept off the server", () => {
  const policy: WitnessPolicyFile = { tenantId: "t", tools: { fetch_doc: { capabilities: ["read"] } }, agents: { a: { allowedTools: ["fetch_doc"] } } };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "copies-"));
  const copies = path.join(dir, "worm");
  let server: WitnessServer;

  before(async () => {
    server = new WitnessServer({ port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: path.join(dir, "data"), policy, receiptCopies: [{ type: "folder", path: copies }] });
    await server.start();
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("writes each receipt off the server as it is made, once, and reports it", async () => {
    await server.guard.decide("a", "s", "fetch_doc", {});
    await server.anchorNow();
    await server.guard.decide("a", "s", "fetch_doc", {});
    await server.anchorNow();
    const files = fs.readdirSync(path.join(copies, "default")).sort();
    assert.equal(files.length, 2);
    const first = path.join(copies, "default", files[0]!);
    assert.throws(() => fs.writeFileSync(first, "{}", { flag: "wx" }), /EEXIST/, "a copy is never replaced");
    const v = await server.verify();
    assert.deepEqual(v.receiptCopies.map((c) => [c.copied, c.behind, c.lastError]), [[2, 0, null]]);
  });

  it("fails the server's own check when the file is edited and fully re-sealed after a stamp", async () => {
    const evidence = path.join(dir, "data", "evidence.jsonl");
    const original = fs.readFileSync(evidence, "utf-8");
    try {
      const lines = original.split("\n");
      const i = lines.findIndex((l) => l.includes('"operation":"tool_call_authorized"'));
      const edited = JSON.parse(lines[i]!);
      edited.summary = "rewritten by an insider";
      lines[i] = JSON.stringify(edited);
      // Re-seal every entry from the edit onwards, so the chain itself checks out again.
      let prevHash = i > 0 ? JSON.parse(lines[i - 1]!).seal.hash : GENESIS;
      for (let k = i; k < lines.length; k++) {
        if (!lines[k]!.trim()) continue;
        const { seal, ...content } = JSON.parse(lines[k]!);
        const hash = await hashEntry(content, seal.seq, prevHash);
        lines[k] = canonical({ ...content, seal: { ...seal, prevHash, hash } });
        prevHash = hash;
      }
      fs.writeFileSync(evidence, lines.join("\n"));
      const v = await server.verify();
      assert.equal(v.chain.ok, true, "the re-sealed chain is internally consistent");
      assert.equal(v.ok, false, "but the timestamp receipts expose it, read from the file and not the server's memory");
      assert.ok(v.anchors.some((a) => !a.ok && /Merkle root mismatch/.test(a.reason ?? "")));
    } finally {
      fs.writeFileSync(evidence, original);
    }
    assert.equal((await server.verify()).ok, true);
  });

  it("lets an auditor catch receipts removed from the server, using the copies", async () => {
    const evidence = path.join(dir, "data", "evidence.jsonl");
    const anchors = path.join(dir, "data", "anchors.jsonl");
    const cli = (extra: string[]) => spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", "verify", evidence, ...extra], { encoding: "utf-8" });
    assert.equal(cli(["--copies", copies, "--workspace", "default"]).status, 0);

    // Someone with full server access cuts off the latest entries and the receipt covering them.
    const keep = fs.readFileSync(anchors, "utf-8").trim().split("\n").slice(0, 1).join("\n") + "\n";
    const tamperedAnchors = path.join(dir, "tampered-anchors.jsonl");
    fs.writeFileSync(tamperedAnchors, keep);
    const lines = fs.readFileSync(evidence, "utf-8").trim().split("\n");
    const lastCovered = (JSON.parse(keep) as { receipt: AnchorReceipt }).receipt.lastSeq;
    const cut = path.join(dir, "cut-evidence.jsonl");
    fs.writeFileSync(cut, lines.slice(0, lastCovered + 1).join("\n") + "\n");
    const onServerOnly = spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", "verify", cut, "--anchors", tamperedAnchors], { encoding: "utf-8" });
    assert.equal(onServerOnly.status, 0, "with only the server's own files, the cut cannot be seen");
    const withCopies = spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", "verify", cut, "--anchors", tamperedAnchors, "--copies", copies, "--workspace", "default"], { encoding: "utf-8" });
    assert.equal(withCopies.status, 1, "the off-server copies expose it");
    assert.match(withCopies.stderr, /missing or different on the server/);
  });
});

describe("Copies to S3 with Object Lock", () => {
  it("signs requests exactly as AWS documents (Signature Version 4)", () => {
    const headers = signV4({
      method: "GET", url: new URL("https://examplebucket.s3.amazonaws.com/test.txt"), headers: { range: "bytes=0-9" }, payload: Buffer.alloc(0),
      region: "us-east-1", accessKey: "AKIAIOSFODNN7EXAMPLE", secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", now: new Date("2013-05-24T00:00:00Z"),
    });
    assert.match(headers.authorization!, /Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41$/);
  });

  it("locks each copy in compliance mode, never overwrites, and treats 'already there' as done", async () => {
    const seen: http.IncomingHttpHeaders[] = [];
    let first = true;
    const s3 = http.createServer((req, res) => {
      seen.push(req.headers);
      req.resume();
      res.writeHead(first ? 200 : 412);
      first = false;
      res.end();
    });
    await new Promise<void>((r) => s3.listen(0, "127.0.0.1", r));
    process.env.AWS_ACCESS_KEY_ID = "AKIDEXAMPLE";
    process.env.AWS_SECRET_ACCESS_KEY = "secret";
    try {
      const t = receiptCopyTarget({ type: "s3", bucket: "evidence", region: "eu-west-2", prefix: "witness/", endpoint: `http://127.0.0.1:${(s3.address() as { port: number }).port}`, retainDays: 30 });
      await t.put("default/000000000000-batch.json", "{}");
      await t.put("default/000000000000-batch.json", "{}"); // A retry: the store says it is already there.
      const h = seen[0]!;
      assert.equal(h["x-amz-object-lock-mode"], "COMPLIANCE");
      assert.ok(Date.parse(String(h["x-amz-object-lock-retain-until-date"])) > Date.now() + 29 * 86_400_000);
      assert.equal(h["if-none-match"], "*");
      assert.ok(h["content-md5"]);
      assert.match(String(h.authorization), /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/eu-west-2\/s3\/aws4_request/);
    } finally {
      delete process.env.AWS_ACCESS_KEY_ID;
      delete process.env.AWS_SECRET_ACCESS_KEY;
      await new Promise<void>((r) => s3.close(() => r()));
    }
  });
});
