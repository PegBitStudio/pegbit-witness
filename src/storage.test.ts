/**
 * PegBit Witness — Durable Storage & Anchoring Test Suite
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";

import { seal } from "./audit.ts";
import type { AuditEntry, SealedEntry } from "./contract.ts";
import { FileAppendSink } from "./storage.ts";
import { anchorBatch, generateEnterpriseKeyPair, LocalMockTSA, verifyAnchorReceipt } from "./anchor.ts";
import { verifyStreamingEvidenceFile } from "./verifier.ts";

const createEntry = (n: number, tenant: string = "tenant_alpha"): AuditEntry => ({
  traceId: `trace_store_${n}`,
  at: new Date(Date.UTC(2026, 9, 28, 14, n)).toISOString(),
  subjectId: n % 2 === 0 ? "user_alice" : "user_bob",
  tenantId: tenant,
  systemId: "sys_claims",
  operation: "prompt_completion",
  summary: `Query ${n}`,
  outcome: "ok",
  provider: "openai",
  model: "gpt-4o",
});

describe("1. FileAppendSink (Durable Append-Only Log)", () => {
  let tempDir: string;
  let logFile: string;

  before(async () => {
    tempDir = await fsp.mkdtemp(path.join(os.tmpdir(), "witness-storage-test-"));
    logFile = path.join(tempDir, "evidence.jsonl");
  });

  after(async () => {
    if (fs.existsSync(tempDir)) {
      await fsp.rm(tempDir, { recursive: true, force: true });
    }
  });

  it("appends blocks sequentially and reads back last entry", async () => {
    const sink = new FileAppendSink({ filePath: logFile });
    await sink.init();

    assert.equal(await sink.last(), null);

    const block0 = await seal(createEntry(0), null);
    await sink.append(block0);

    const block1 = await seal(createEntry(1), block0);
    await sink.append(block1);

    const last = await sink.last();
    assert.equal(last!.seal.seq, 1);
    assert.equal(last!.seal.hash, block1.seal.hash);
  });

  it("reloads chain state from disk on fresh instance without losing position", async () => {
    const freshSink = new FileAppendSink({ filePath: logFile });
    await freshSink.init();

    const last = await freshSink.last();
    assert.notEqual(last, null);
    assert.equal(last!.seal.seq, 1);

    const block2 = await seal(createEntry(2), last);
    await freshSink.append(block2);

    const updatedLast = await freshSink.last();
    assert.equal(updatedLast!.seal.seq, 2);
  });

  it("rejects out-of-order append attempts", async () => {
    const sink = new FileAppendSink({ filePath: logFile });
    await sink.init();

    const invalidBlock = {
      ...createEntry(10),
      seal: { seq: 10, prevHash: "some_hash", hash: "fake_hash" },
    };

    await assert.rejects(async () => {
      await sink.append(invalidBlock);
    }, /Out-of-order block rejected/);
  });

  it("queries stored blocks with filtering and cursor pagination", async () => {
    const sink = new FileAppendSink({ filePath: logFile });
    await sink.init();

    const page = await sink.query({ subjectId: "user_alice", limit: 10 });
    assert.equal(page.entries.length, 2);
    assert.equal(page.entries[0]!.subjectId, "user_alice");
    assert.equal(page.entries[1]!.subjectId, "user_alice");
  });

  it("verifies the stored on-disk chain passes streaming cryptographic integrity", async () => {
    const report = await verifyStreamingEvidenceFile(logFile);
    assert.equal(report.ok, true);
    assert.equal(report.totalEntries, 3);
  });

  it("recovers gracefully from torn writes at EOF", async () => {
    // Simulate power loss torn write: append truncated invalid JSON line to EOF
    await fsp.appendFile(logFile, '{"traceId": "torn_write_incomplete_line\n', "utf-8");

    const recoverySink = new FileAppendSink({ filePath: logFile });
    await recoverySink.init();

    const last = await recoverySink.last();
    assert.notEqual(last, null);
    assert.equal(last!.seal.seq, 2); // Still successfully identified last valid block!
  });
});

describe("2. External RFC 3161 & Ed25519 Anchoring", () => {
  it("anchors a batch with organisation Ed25519 digital signature and verifies", async () => {
    const entries: SealedEntry[] = [];
    for (let i = 0; i < 5; i++) {
      const prev = entries.length > 0 ? entries[entries.length - 1]! : null;
      entries.push(await seal(createEntry(i), prev));
    }

    const enterpriseKeys = generateEnterpriseKeyPair();
    const { batch, receipt } = await anchorBatch(
      "batch_2026_q4_01",
      entries,
      new LocalMockTSA(),
      enterpriseKeys
    );

    assert.equal(batch.leafCount, 5);
    assert.equal(receipt.batchId, "batch_2026_q4_01");
    assert.match(receipt.merkleRoot, /^[0-9a-f]{64}$/);
    assert.notEqual(receipt.enterpriseSignature, undefined);
    assert.notEqual(receipt.enterprisePublicKey, undefined);

    const verification = await verifyAnchorReceipt(receipt, entries);
    assert.equal(verification.ok, true);
  });

  it("detects tampered anchor receipts", async () => {
    const entries: SealedEntry[] = [];
    for (let i = 0; i < 3; i++) {
      const prev = entries.length > 0 ? entries[entries.length - 1]! : null;
      entries.push(await seal(createEntry(i), prev));
    }

    const { receipt } = await anchorBatch("batch_tamper_test", entries, new LocalMockTSA());

    const tamperedReceipt = { ...receipt, leafCount: 999 };
    const check = await verifyAnchorReceipt(tamperedReceipt, entries);
    assert.equal(check.ok, false);
    assert.match(check.reason!, /Receipt hash mismatch/i);
  });

  it("rejects a receipt checked against different entries of the same count", async () => {
    const entries: SealedEntry[] = [];
    for (let i = 0; i < 3; i++) {
      const prev = entries.length > 0 ? entries[entries.length - 1]! : null;
      entries.push(await seal(createEntry(i), prev));
    }
    const { receipt } = await anchorBatch("batch_swap_test", entries, new LocalMockTSA());

    const others: SealedEntry[] = [];
    for (let i = 10; i < 13; i++) {
      const prev = others.length > 0 ? others[others.length - 1]! : null;
      others.push(await seal(createEntry(i), prev));
    }
    const check = await verifyAnchorReceipt(receipt, others);
    assert.equal(check.ok, false);
    assert.match(check.reason!, /Merkle root mismatch/i);
  });
});
