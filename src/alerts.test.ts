import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { memorySink } from "./audit.ts";
import {
  AlertDispatcher,
  alertFromEntry,
  destinationFromConfig,
  destinationsFromEnv,
  toCef,
  type WitnessAlert,
} from "./alerts.ts";
import type { SealedEntry } from "./contract.ts";
import { WitnessGuard } from "./guard.ts";

// One fake receiver standing in for Slack, Teams, Splunk and a webhook.
const received: { path: string; headers: http.IncomingHttpHeaders; body: any }[] = [];
let failNext = 0;
const receiver = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    if (failNext > 0) {
      failNext--;
      res.writeHead(503);
      res.end("busy");
      return;
    }
    received.push({ path: req.url ?? "", headers: req.headers, body: JSON.parse(raw) });
    res.writeHead(200);
    res.end("ok");
  });
});
let base = "";

before(async () => {
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(receiver.address() as { port: number }).port}`;
});
after(() => receiver.close());

async function blockedEntry(): Promise<SealedEntry> {
  const sink = memorySink();
  const guard = new WitnessGuard({
    sink,
    tenantId: "bank",
    tools: { read_file: { capabilities: ["read"], pathArg: "path" } },
    agents: { analyst: { allowedTools: ["read_file"] } },
  });
  await guard.run("analyst", "s1", "read_file", { path: ".env" }, async () => "").catch(() => {});
  return sink.entries.find((e) => e.operation === "tool_call_blocked") as SealedEntry;
}

describe("Alerts", () => {
  it("turns security events into alerts and ignores routine ones", async () => {
    const entry = await blockedEntry();
    const alert = alertFromEntry(entry, "https://witness.bank/dashboard")!;
    assert.equal(alert.severity, "critical");
    assert.match(alert.title, /Blocked: analyst tried to run read_file/);
    assert.equal(alert.evidence.seq, entry.seal.seq);
    assert.equal(alertFromEntry({ ...entry, operation: "tool_call_authorized" }), null);
    assert.equal(alertFromEntry({ ...entry, security: undefined }), null);
  });

  it("delivers to Slack, Teams, Splunk and a webhook in their formats", async () => {
    received.length = 0;
    const dispatcher = new AlertDispatcher({
      destinations: [
        destinationFromConfig({ type: "slack", url: `${base}/slack` }),
        destinationFromConfig({ type: "teams", url: `${base}/teams` }),
        destinationFromConfig({ type: "splunk", url: `${base}/services/collector/event`, token: "hec-token", index: "ai_security" }),
        destinationFromConfig({ type: "webhook", url: `${base}/hook`, headers: { Authorization: "Bearer abc" } }),
      ],
    });
    const results = await dispatcher.dispatchEntry(await blockedEntry());
    assert.deepEqual(results.map((r) => r.ok), [true, true, true, true]);

    const by = (p: string) => received.find((r) => r.path === p)!;
    assert.match(by("/slack").body.text, /Blocked/);
    assert.equal(by("/slack").body.blocks[0].type, "header");
    assert.equal(by("/teams").body.attachments[0].contentType, "application/vnd.microsoft.card.adaptive");
    assert.equal(by("/services/collector/event").headers.authorization, "Splunk hec-token");
    assert.equal(by("/services/collector/event").body.index, "ai_security");
    assert.equal(by("/services/collector/event").body.event.operation, "tool_call_blocked");
    assert.equal(by("/hook").headers.authorization, "Bearer abc");
  });

  it("retries a destination that is briefly down", async () => {
    received.length = 0;
    failNext = 2;
    const dispatcher = new AlertDispatcher({ destinations: [destinationFromConfig({ type: "webhook", url: `${base}/hook` })] });
    const [result] = await dispatcher.dispatchEntry(await blockedEntry());
    assert.equal(result!.ok, true);
    assert.equal(received.length, 1);
  });

  it("reports, and does not throw, when a destination stays down", async () => {
    const lines: string[] = [];
    const dispatcher = new AlertDispatcher({ destinations: [destinationFromConfig({ type: "webhook", url: "http://127.0.0.1:1/unreachable" })], log: (l) => lines.push(l) });
    const [result] = await dispatcher.dispatchEntry(await blockedEntry());
    assert.equal(result!.ok, false);
    assert.equal(lines.length, 1);
  });

  it("sends CEF over syslog for SIEMs like Microsoft Sentinel", async () => {
    const sock = dgram.createSocket("udp4");
    await new Promise<void>((r) => sock.bind(0, "127.0.0.1", () => r()));
    const message = new Promise<string>((r) => sock.once("message", (m) => r(m.toString())));
    const dispatcher = new AlertDispatcher({ destinations: [destinationFromConfig({ type: "syslog", host: "127.0.0.1", port: sock.address().port })] });
    await dispatcher.dispatchEntry(await blockedEntry());
    const line = await message;
    sock.close();
    assert.match(line, /^<82>1 /);
    assert.match(line, /CEF:0\|PegBit\|Witness\|1\.0\|tool_call_blocked\|/);
    assert.match(line, /suser=analyst/);
  });

  it("escapes CEF special characters", () => {
    const a = { title: "a|b", operation: "op", detail: "x=y\\z", at: new Date().toISOString(), agentId: "ag", tenantId: "t", sessionId: "s", evidence: { seq: 1, hash: "h" }, riskScore: 1, severity: "warning" } as unknown as WitnessAlert;
    const cef = toCef(a);
    assert.match(cef, /\|a\\\|b\|/);
    assert.match(cef, /msg=x\\=y\\\\z/);
  });

  it("writes JSON lines for a log forwarder", async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "witness-alerts-")), "alerts.jsonl");
    const dispatcher = new AlertDispatcher({ destinations: [destinationFromConfig({ type: "file", path: file })] });
    await dispatcher.dispatchEntry(await blockedEntry());
    assert.equal(JSON.parse(fs.readFileSync(file, "utf-8").trim()).operation, "tool_call_blocked");
  });

  it("reads destinations from environment variables", () => {
    const cfg = destinationsFromEnv({ WITNESS_SLACK_WEBHOOK: "https://hooks.slack.com/x", WITNESS_SYSLOG: "siem.bank:6514:tcp" });
    assert.deepEqual(cfg, [
      { type: "slack", url: "https://hooks.slack.com/x" },
      { type: "syslog", host: "siem.bank", port: 6514, protocol: "tcp" },
    ]);
  });
});
