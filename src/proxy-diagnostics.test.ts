import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { gzipSync, gunzipSync } from "node:zlib";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { memorySink } from "./audit.ts";
import { WitnessProxy } from "./proxy.ts";
import { WitnessServer } from "./server.ts";

let responseBody = Buffer.alloc(0);
let responseStatus = 400;
let responseHeaders: http.OutgoingHttpHeaders = {};
const upstream = http.createServer((_req, res) => {
  res.writeHead(responseStatus, responseHeaders);
  res.end(responseBody);
});
let upstreamUrl = "";

before(async () => {
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  upstreamUrl = `http://127.0.0.1:${(upstream.address() as { port: number }).port}`;
});
after(() => upstream.close());

function post(port: number): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
  const payload = Buffer.from(JSON.stringify({ model: "claude-haiku-5-5", messages: [{ role: "user", content: "private prompt" }] }));
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: "/v1/messages", method: "POST", headers: { "content-type": "application/json", "content-length": payload.length } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.end(payload);
  });
}

describe("provider error diagnostics", () => {
  for (const mode of ["streaming", "guarded"] as const) {
    it(`extracts safe fields from a compressed 400 in ${mode} mode`, async () => {
      const providerError = JSON.stringify({ error: { type: "invalid_request_error", code: "invalid_request", param: "messages[0].content", message: "private prompt text must not be stored" } });
      responseBody = gzipSync(providerError);
      responseStatus = 400;
      responseHeaders = { "content-type": "application/json", "content-encoding": "gzip", "request-id": "req_12345" };
      const sink = memorySink();
      const proxy = new WitnessProxy({ sink, upstreamBaseUrl: upstreamUrl, failMode: mode === "streaming" ? "open" : "closed" });
      const { port } = await proxy.listen(0, "127.0.0.1");
      try {
        const result = await post(port);
        assert.equal(result.status, 400);
        assert.equal(result.headers["content-encoding"], "gzip", "the encoding header must match the forwarded bytes");
        assert.equal(gunzipSync(result.body).toString(), providerError, "the provider response remains unchanged for the caller");
        for (let i = 0; i < 30 && !sink.entries.length; i++) await new Promise((resolve) => setTimeout(resolve, 10));
        const failure = sink.entries.find((entry) => entry.operation === (mode === "streaming" ? "proxy_stream" : "model_response"));
        assert.ok(failure, "the failure is sealed");
        assert.equal(failure.metadata?.providerStatus, 400);
        assert.equal(failure.metadata?.diagnosticClass, "invalid_request");
        assert.equal(failure.metadata?.providerErrorType, "invalid_request_error");
        assert.equal(failure.metadata?.providerErrorCode, "invalid_request");
        assert.equal(failure.metadata?.providerErrorParam, "messages[0].content");
        assert.equal(failure.metadata?.providerRequestId, "req_12345");
        assert.ok(!JSON.stringify(failure).includes("private prompt text"), "provider message text is not sealed");
        assert.ok(!JSON.stringify(failure).includes("private prompt\""), "the prompt is not sealed");
      } finally {
        await proxy.close();
      }
    });
  }

  it("alerts once when failures cross the configured threshold, then observes the cooldown", async () => {
    responseBody = Buffer.from(JSON.stringify({ error: { type: "invalid_request_error", code: "invalid_request" } }));
    responseStatus = 400;
    responseHeaders = { "content-type": "application/json" };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-provider-alert-"));
    const alertFile = path.join(dir, "alerts.jsonl");
    const server = new WitnessServer({
      workspaces: [{
        id: "diagnostics",
        dataDir: path.join(dir, "workspace"),
        policy: { tenantId: "diagnostics", tools: {}, agents: {} },
        keys: [{ role: "agent", key: "diagnostics-agent-key-1234" }],
        proxy: { port: 0, upstream: upstreamUrl },
        alerts: [{ type: "file", path: alertFile }],
        providerErrorAlerts: { threshold: 2, windowSec: 60, cooldownSec: 600 },
      }],
      port: 0,
      anchorIntervalSec: 0,
      offlineTsa: true,
      apiKey: "diagnostics-admin-key-1234",
      log: () => {},
    });
    const started = await server.start();
    try {
      const url = `http://127.0.0.1:${started.proxyPorts.diagnostics}/v1/messages`;
      const request = () => fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-witness-key": "diagnostics-agent-key-1234" },
        body: JSON.stringify({ model: "claude-haiku-5-5", messages: [{ role: "user", content: "test" }] }),
      });
      assert.equal((await request()).status, 400);
      assert.equal((await request()).status, 400);
      assert.equal((await request()).status, 400);
      for (let i = 0; i < 60 && !fs.existsSync(alertFile); i++) await new Promise((resolve) => setTimeout(resolve, 20));
      const alerts = fs.readFileSync(alertFile, "utf-8").trim().split("\n").map((line) => JSON.parse(line));
      assert.equal(alerts.length, 1, "only the threshold crossing sends an alert during cooldown");
      assert.equal(alerts[0].operation, "provider_error_spike");
      assert.match(alerts[0].title, /2 provider errors/);
      assert.match(alerts[0].detail, /HTTP 400/);
      assert.equal(alerts[0].evidence.seq, 4, "the spike points to the second failed response entry");

      const fallbackUrl = `http://127.0.0.1:${started.port}/api/provider-fallback`;
      const fallbackPayload = {
        traceId: "example_trace_1", provider: "anthropic", model: "claude-haiku-5-5",
        gatewayStatus: 503, gatewaySource: "gateway", reason: "gateway_error",
      };
      const reportFallback = (gatewaySource: string) => fetch(fallbackUrl, {
        method: "POST",
        headers: { "content-type": "application/json", "x-witness-key": "diagnostics-agent-key-1234", "x-witness-workspace": "diagnostics" },
        body: JSON.stringify({ ...fallbackPayload, gatewaySource }),
      });
      assert.equal((await reportFallback("provider")).status, 400, "provider errors must not be treated as gateway failures");
      assert.equal((await reportFallback("gateway")).status, 202);
      const evidence = fs.readFileSync(path.join(dir, "workspace", "evidence.jsonl"), "utf-8").trim().split("\n").map((line) => JSON.parse(line));
      const fallbackEntry = evidence.find((entry) => entry.operation === "provider_fallback");
      assert.ok(fallbackEntry, "the caller-reported fallback is sealed");
      assert.match(fallbackEntry.summary, /Application reported direct provider fallback/);
      assert.equal(fallbackEntry.subjectId, "agent_client");
      assert.ok(!JSON.stringify(fallbackEntry).includes("private"), "fallback reports contain no prompt or provider body");
    } finally {
      await server.stop();
    }
  });
});
