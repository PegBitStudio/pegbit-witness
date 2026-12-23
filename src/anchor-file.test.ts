// Timestamping an evidence file without a server (witness anchor, witness watch --anchor-every).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { record } from "./audit.ts";
import { FileAppendSink } from "./storage.ts";
import { anchorEvidenceFile } from "./anchor-file.ts";
import { readAnchorLines } from "./anchor-check.ts";

const repo = path.resolve(import.meta.dirname, "..");
const cli = (...args: string[]) => spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", ...args], { cwd: repo, encoding: "utf-8", timeout: 60_000 });

async function addEntries(file: string, n: number, label = "step") {
  const sink = new FileAppendSink({ filePath: file });
  for (let i = 0; i < n; i++) {
    await record(sink, { traceId: `${label}-${i}`, at: new Date().toISOString(), subjectId: "workstation", tenantId: "t", operation: "file_modified", summary: `${label} ${i}`, outcome: "ok" });
  }
}
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "witness-anchorfile-"));

describe("timestamping an evidence file", () => {
  it("writes chained receipts beside the evidence, and verify then passes", async () => {
    const dir = tmp();
    const evidence = path.join(dir, "evidence.jsonl");
    await addEntries(evidence, 5);
    const first = await anchorEvidenceFile({ evidencePath: evidence, offline: true });
    assert.ok(first.record);
    assert.equal(first.record!.receipt.firstSeq, 0);
    assert.equal(first.record!.receipt.lastSeq, 4);
    assert.equal(first.genuine, false, "a development timestamp is never called genuine");
    assert.equal(first.record!.publicTsa, false);
    assert.equal(cli("verify", evidence).status, 0, "verify now has receipts to check");

    // Nothing new: no second receipt.
    assert.equal((await anchorEvidenceFile({ evidencePath: evidence, offline: true })).record, null);

    // More entries: a second receipt that chains to the first.
    await addEntries(evidence, 3, "later");
    const second = await anchorEvidenceFile({ evidencePath: evidence, offline: true });
    assert.equal(second.record!.receipt.firstSeq, 5);
    assert.equal(second.record!.receipt.lastSeq, 7);
    assert.equal(second.record!.prevRecordHash, first.record!.recordHash);
    assert.equal(readAnchorLines(path.join(dir, "anchors.jsonl")).length, 2);
    const v = cli("verify", evidence);
    assert.equal(v.status, 0, v.stdout + v.stderr);
    assert.match(v.stdout, /2 checked/);
  });

  it("refuses to timestamp a broken chain, so the damage is never made to look sealed in", async () => {
    const dir = tmp();
    const evidence = path.join(dir, "evidence.jsonl");
    await addEntries(evidence, 6);
    const lines = fs.readFileSync(evidence, "utf-8").trim().split("\n");
    const e = JSON.parse(lines[2]!);
    e.summary = "edited";
    lines[2] = JSON.stringify(e);
    fs.writeFileSync(evidence, lines.join("\n") + "\n");
    await assert.rejects(anchorEvidenceFile({ evidencePath: evidence, offline: true }), /broken chain \(entry 2/);
    assert.ok(!fs.existsSync(path.join(dir, "anchors.jsonl")), "nothing was written");
  });

  it("refuses to add to receipts that do not match the evidence, or that run past its end", async () => {
    const dir = tmp();
    const evidence = path.join(dir, "evidence.jsonl");
    await addEntries(evidence, 6);
    await anchorEvidenceFile({ evidencePath: evidence, offline: true });
    const anchorsFile = path.join(dir, "anchors.jsonl");
    // A cut-off ending: fewer entries than the receipt covers.
    const lines = fs.readFileSync(evidence, "utf-8").trim().split("\n");
    const cut = path.join(dir, "cut.jsonl");
    fs.writeFileSync(cut, lines.slice(0, 3).join("\n") + "\n");
    await assert.rejects(anchorEvidenceFile({ evidencePath: cut, anchorsPath: anchorsFile, offline: true }), /cut off|do not match/);
    // A receipt that was edited.
    const a = JSON.parse(fs.readFileSync(anchorsFile, "utf-8").trim());
    a.receipt.merkleRoot = "0".repeat(64);
    fs.writeFileSync(anchorsFile, JSON.stringify(a) + "\n");
    await addEntries(evidence, 1, "more");
    await assert.rejects(anchorEvidenceFile({ evidencePath: evidence, offline: true }), /do not match this evidence/);
  });

  it("never falls back to a development timestamp when the time authority cannot be reached", async () => {
    const dir = tmp();
    const evidence = path.join(dir, "evidence.jsonl");
    await addEntries(evidence, 3);
    await assert.rejects(anchorEvidenceFile({ evidencePath: evidence, tsa: { requestTimestamp: async () => { throw new Error("connect ECONNREFUSED"); } } as never }), /ECONNREFUSED/);
    assert.ok(!fs.existsSync(path.join(dir, "anchors.jsonl")), "no receipt of any kind was written");
  });

  it("the command line says what happened, and says so when the timestamp is only for development", async () => {
    const dir = tmp();
    const evidence = path.join(dir, "evidence.jsonl");
    await addEntries(evidence, 4);
    const dev = cli("anchor", evidence, "--offline");
    assert.equal(dev.status, 0, dev.stderr);
    assert.match(dev.stdout, /TIMESTAMPED/);
    assert.match(dev.stdout, /Entries:\s+0 to 3/);
    assert.match(dev.stdout, /Development timestamp/);
    assert.match(cli("anchor", evidence, "--offline").stdout, /Nothing new to timestamp/);

    const dir2 = tmp();
    const evidence2 = path.join(dir2, "evidence.jsonl");
    await addEntries(evidence2, 2);
    const down = cli("anchor", evidence2, "--tsa", "http://127.0.0.1:9/");
    assert.equal(down.status, 1);
    assert.match(down.stderr, /Not timestamped/);
    assert.match(down.stderr, /Nothing was written/);
    assert.ok(!fs.existsSync(path.join(dir2, "anchors.jsonl")));
  });

  it("watch --anchor-every needs a number", () => {
    const r = cli("watch", ".", "--anchor-every", "soon");
    assert.equal(r.status, 1);
    assert.match(r.stderr, /needs a number of minutes/);
  });
});
