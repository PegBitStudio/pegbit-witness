import { describe, it } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import fsp from "node:fs/promises";
import { generateComplianceReport } from "./report.ts";
import { createAudit, memorySink, record } from "./audit.ts";
import { FileAppendSink } from "./storage.ts";

describe("Evidence Report & Compliance Package Generator", () => {
  it("generates an HTML evidence report from valid evidence without inventing claims", async () => {
    const testDir = path.resolve("./data/test_report");
    await fsp.mkdir(testDir, { recursive: true });
    const logFile = path.join(testDir, "test_evidence.jsonl");
    const outHtml = path.join(testDir, "test_report.html");

    // Clean up
    try { await fsp.unlink(logFile); } catch {}
    try { await fsp.unlink(outHtml); } catch {}

    const sink = new FileAppendSink({ filePath: logFile });
    await sink.init();

    // Create 3 sealed entries
    await record(sink, {
      traceId: "t1",
      at: new Date().toISOString(),
      subjectId: "sub_1",
      tenantId: "ten_test",
      systemId: "sys_test_v1",
      operation: "credit_score",
      summary: "Evaluated applicant risk",
      outcome: "approved",
      latencyMs: 120,
    });

    await record(sink, {
      traceId: "t2",
      at: new Date().toISOString(),
      subjectId: "sub_2",
      tenantId: "ten_test",
      systemId: "sys_test_v1",
      operation: "fraud_check",
      summary: "Passed KYC check",
      outcome: "approved",
      latencyMs: 80,
    });

    const result = await generateComplianceReport({
      logFilePath: logFile,
      outputPath: outHtml,
      systemId: "sys_test_v1",
      systemName: "Automated Lending Agent",
      legalOwner: "Test CRO Officer",
    });

    assert.equal(result.metrics.totalBlocks, 2);
    assert.equal(result.metrics.unbroken, true);
    assert.equal(result.metrics.firstSeq, 0);
    assert.equal(result.metrics.lastSeq, 1);
    assert.equal(result.metrics.avgLatencyMs, 100);
    assert.equal(result.metrics.operationsCount["credit_score"], 1);
    assert.equal(result.metrics.operationsCount["fraud_check"], 1);
    assert.ok(result.metrics.merkleRoot.length === 64);
    assert.ok(result.metrics.enterpriseSignature.length > 20);

    const fileContent = await fsp.readFile(outHtml, "utf-8");
    assert.ok(fileContent.includes("AI System Cryptographic Evidence Report"));
    assert.ok(fileContent.includes("sys_test_v1"));
    assert.ok(fileContent.includes("Test CRO Officer"));
    assert.ok(fileContent.includes("FRE 902(13)"));
    assert.ok(fileContent.includes(result.metrics.merkleRoot));

    // Nothing is claimed that the evidence cannot show.
    assert.ok(fileContent.includes("CHAIN VERIFIED"));
    assert.ok(fileContent.includes("Not a certification"));
    for (const invented of ["PRODUCTION", "MAPPED", "Claire Vance", "FIPS", "HARDWARE", "Hardware Security Module", "PASS (100.0%)", "Zero behavioral refusal drift"]) {
      assert.ok(!fileContent.includes(invented), `report must not contain ${invented}`);
    }

    // Cleanup
    try {
      await fsp.unlink(logFile);
      await fsp.unlink(outHtml);
      await fsp.rmdir(testDir);
    } catch {}
  });

  it("accurately detects tampered evidence and flags unbroken as false in metrics", async () => {
    const testDir = path.resolve("./data/test_tamper_report");
    await fsp.mkdir(testDir, { recursive: true });
    const logFile = path.join(testDir, "tampered_evidence.jsonl");
    const outHtml = path.join(testDir, "tampered_report.html");

    const sink = new FileAppendSink({ filePath: logFile });
    await sink.init();

    await record(sink, {
      traceId: "t1",
      at: new Date().toISOString(),
      subjectId: "sub_1",
      tenantId: "ten_test",
      systemId: "sys_test_v1",
      operation: "credit_score",
      summary: "Legitimate record",
      outcome: "rejected",
    });

    // Tamper the on-disk file
    const content = await fsp.readFile(logFile, "utf-8");
    const parsed = JSON.parse(content.trim());
    parsed.outcome = "approved"; // altered
    await fsp.writeFile(logFile, JSON.stringify(parsed) + "\n", "utf-8");

    const result = await generateComplianceReport({
      logFilePath: logFile,
      outputPath: outHtml,
    });

    assert.equal(result.metrics.unbroken, false);
    const fileContent = await fsp.readFile(outHtml, "utf-8");
    assert.ok(fileContent.includes("TAMPERING DETECTED"));
    // A failed chain must never carry a pass badge or the "no changes" wording.
    assert.ok(fileContent.includes("CHAIN FAILED"));
    assert.ok(!fileContent.includes("CHAIN VERIFIED"));
    assert.ok(!fileContent.includes("with no gaps or changes"));
    // Fields the caller did not supply say so, rather than showing a made-up name.
    assert.ok(fileContent.includes("Not provided"));
    assert.ok(!fileContent.includes("Claire Vance"));

    // Cleanup
    try {
      await fsp.unlink(logFile);
      await fsp.unlink(outHtml);
      await fsp.rmdir(testDir);
    } catch {}
  });
});
