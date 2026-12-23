/**
 * PegBit Witness — Ingestion & Proxy Gateway Test Suite
 * 
 * Verifies:
 * 1. WitnessClient transparent wrapper (Split-plane hashing, fail-open)
 * 2. WitnessProxy reverse gateway (Streaming pass-through, zero-code sealing)
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { memorySink } from "./audit.ts";
import { WitnessClient } from "./client.ts";
import { WitnessProxy } from "./proxy.ts";
import { verifyEvidenceChain } from "./verifier.ts";

describe("1. WitnessClient Drop-in Wrapper", () => {
  it("seals a successful execution with input and output hashes", async () => {
    const sink = memorySink();
    const client = new WitnessClient({
      sink,
      tenantId: "tenant_fintech",
      systemId: "sys_underwriter",
      subjectId: "officer_101",
    });

    const fakePrompt = { prompt: "Calculate debt-to-income for applicant 404" };
    const fakeModelResponse = { decision: "approved", creditLimit: 50000 };

    const result = await client.execute(
      {
        operation: "prompt_completion",
        provider: "anthropic",
        model: "claude-3-5-sonnet",
        input: fakePrompt,
      },
      async () => {
        return fakeModelResponse;
      }
    );

    assert.deepEqual(result.output, fakeModelResponse);
    assert.equal(typeof result.latencyMs, "number");
    assert.equal(sink.entries.length, 1);

    const record = sink.entries[0]!;
    assert.equal(record.seal.seq, 0);
    assert.equal(record.seal.prevHash, "genesis");
    assert.equal(record.outcome, "ok");
    assert.equal(record.tenantId, "tenant_fintech");
    assert.equal(record.model, "claude-3-5-sonnet");
    assert.match(record.payloadProof!.inputHash, /^[0-9a-f]{64}$/);
    assert.match(record.payloadProof!.outputHash, /^[0-9a-f]{64}$/);

    const report = await verifyEvidenceChain(sink.entries);
    assert.equal(report.ok, true);
  });

  it("seals failed executions with outcome='failed' and propagates error", async () => {
    const sink = memorySink();
    const client = new WitnessClient({
      sink,
      tenantId: "tenant_health",
      systemId: "sys_clinical",
    });

    await assert.rejects(
      async () => {
        await client.execute(
          {
            operation: "tool_call",
            provider: "custom",
            model: "agent-triage",
            input: { query: "Fetch patient record 123" },
          },
          async () => {
            throw new Error("Database timeout");
          }
        );
      },
      /Database timeout/
    );

    assert.equal(sink.entries.length, 1);
    assert.equal(sink.entries[0]!.outcome, "failed");
    assert.match(sink.entries[0]!.summary, /Database timeout/);
  });

  it("fails open when audit sink fails and strictMode is false (default)", async () => {
    const brokenSink = {
      async last() { return null; },
      async append() { throw new Error("Sink disk full"); },
    };

    const client = new WitnessClient({
      sink: brokenSink,
      tenantId: "tenant_retail",
      strictMode: false,
    });

    // Should NOT throw even though sink threw
    const result = await client.execute(
      {
        operation: "chat",
        provider: "openai",
        model: "gpt-4o",
        input: { text: "Hello" },
      },
      async () => "World"
    );

    assert.equal(result.output, "World");
    assert.equal(result.sealedRecord, undefined);
  });
});

describe("2. WitnessProxy Reverse Gateway", () => {
  let mockUpstreamServer: http.Server;
  let mockUpstreamPort: number;
  let proxy: WitnessProxy;
  let proxyPort: number;
  const proxySink = memorySink();

  before(async () => {
    // 1. Setup Mock Upstream Server (simulating OpenAI)
    mockUpstreamServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        if (req.url === "/v1/chat/completions") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({
            id: "chatcmpl_mock123",
            model: "gpt-4o",
            choices: [{ message: { role: "assistant", content: "Loan approved under policy 4B." } }],
            usage: { prompt_tokens: 15, completion_tokens: 8, total_tokens: 23 },
          }));
        } else if (req.url === "/v1/stream") {
          // SSE Stream
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
          });
          res.write("data: {\"chunk\": 1}\n\n");
          res.write("data: {\"chunk\": 2}\n\n");
          res.end("data: [DONE]\n\n");
        } else {
          res.writeHead(404);
          res.end("Not Found");
        }
      });
    });

    await new Promise<void>((resolve) => {
      mockUpstreamServer.listen(0, "127.0.0.1", () => {
        const addr = mockUpstreamServer.address();
        if (typeof addr === "object" && addr) {
          mockUpstreamPort = addr.port;
        }
        resolve();
      });
    });

    // 2. Setup WitnessProxy forwarding to mockUpstream
    proxy = new WitnessProxy({
      sink: proxySink,
      upstreamBaseUrl: `http://127.0.0.1:${mockUpstreamPort}`,
      defaultTenantId: "bank_corp",
      defaultSystemId: "sys_gateway",
    });

    const info = await proxy.listen(0, "127.0.0.1");
    proxyPort = info.port;
  });

  after(async () => {
    await proxy.close();
    await new Promise<void>((resolve) => mockUpstreamServer.close(() => resolve()));
  });

  it("transparently forwards JSON request and seals execution into chain", async () => {
    const payload = JSON.stringify({
      model: "gpt-4o",
      messages: [{ role: "user", content: "Review loan risk" }],
    });

    const response = await fetch(`http://127.0.0.1:${proxyPort}/v1/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Subject-Id": "underwriter_99",
      },
      body: payload,
    });

    assert.equal(response.status, 200);
    const data = await response.json() as any;
    assert.equal(data.choices[0].message.content, "Loan approved under policy 4B.");

    // Wait briefly for async sealing to finish
    await new Promise((r) => setTimeout(r, 50));

    assert.equal(proxySink.entries.length, 1);
    const entry = proxySink.entries[0]!;
    assert.equal(entry.seal.seq, 0);
    assert.equal(entry.model, "gpt-4o");
    assert.equal(entry.outcome, "ok");
    assert.equal(entry.subjectId, "underwriter_99");
    assert.match(entry.payloadProof!.inputHash, /^[0-9a-f]{64}$/);
    assert.match(entry.payloadProof!.outputHash, /^[0-9a-f]{64}$/);

    const report = await verifyEvidenceChain(proxySink.entries);
    assert.equal(report.ok, true);
  });

  it("streams Server-Sent Events (SSE) directly while computing cumulative hash", async () => {
    const response = await fetch(`http://127.0.0.1:${proxyPort}/v1/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o-stream" }),
    });

    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "text/event-stream");

    const text = await response.text();
    assert.match(text, /\[DONE\]/);

    // Wait briefly for async sealing
    await new Promise((r) => setTimeout(r, 50));

    assert.equal(proxySink.entries.length, 2);
    const streamEntry = proxySink.entries[1]!;
    assert.equal(streamEntry.seal.seq, 1);
    assert.equal(streamEntry.seal.prevHash, proxySink.entries[0]!.seal.hash);
    assert.equal(streamEntry.outcome, "ok");

    const report = await verifyEvidenceChain(proxySink.entries);
    assert.equal(report.ok, true);
  });
});
