// Records that go silent, a provider key that stops working, who answered a call, and email alerts.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { AlertDispatcher, destinationFromConfig, emailDestination, type WitnessAlert } from "./alerts.ts";
import type { SealedEntry } from "./contract.ts";
import { isTrafficOperation, OperationalMonitor, parseSilenceRules, silenceThreshold } from "./monitor.ts";
import { keyShapeProblem, probeProviderKey, providerKind } from "./provider-key.ts";
import { WitnessServer } from "./server.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const entry = (operation: string, at: string, seq = 0): SealedEntry => ({ traceId: "t", at, subjectId: "x", tenantId: "t", operation, summary: "s", outcome: "ok", seal: { seq, prevHash: "genesis", hash: `h${seq}` } }) as SealedEntry;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("silence limits", () => {
  it("reads minutes with optional UTC hours, and refuses nonsense in plain words", () => {
    assert.deepEqual(parseSilenceRules("180"), [{ afterMinutes: 180 }]);
    assert.deepEqual(parseSilenceRules("60@23-6, 360"), [{ afterMinutes: 60, fromHourUtc: 23, toHourUtc: 6 }, { afterMinutes: 360 }]);
    assert.throws(() => parseSilenceRules("soon"), /Cannot read "soon"/);
    assert.throws(() => parseSilenceRules("0"), /at least 1 minute/);
    assert.throws(() => parseSilenceRules("60@25-3"), /hours run from 0 to 23/);
    assert.throws(() => parseSilenceRules(""), /at least one limit/);
  });

  it("picks the limit for the hour, across midnight too", () => {
    const rules = parseSilenceRules("60@23-6,360");
    const at = (h: number) => new Date(Date.UTC(2026, 10, 18, h, 30));
    assert.equal(silenceThreshold(rules, at(23)), 60);
    assert.equal(silenceThreshold(rules, at(2)), 60);
    assert.equal(silenceThreshold(rules, at(5)), 60);
    assert.equal(silenceThreshold(rules, at(6)), 360);
    assert.equal(silenceThreshold(rules, at(14)), 360);
    assert.equal(silenceThreshold(parseSilenceRules("30@9-17"), at(20)), null, "no limit outside the hours when none covers them");
  });

  it("counts app traffic, not people using the console", () => {
    for (const op of ["model_request", "model_response", "proxy_stream", "tool_call_authorized", "tool_call_blocked", "tool_result", "content_ingested", "vendor_event"]) assert.ok(isTrafficOperation(op), op);
    for (const op of ["console_sign_in", "access_changed", "evidence_exported", "policy_changed", "agent_frozen"]) assert.ok(!isTrafficOperation(op), op);
  });
});

describe("the silence monitor", () => {
  const make = (rules: string, clock: { t: number }, sent: WitnessAlert[]) => {
    const alerts = new AlertDispatcher({ destinations: [{ name: "test", send: async (a) => { sent.push(a); } }], log: () => {} });
    return new OperationalMonitor({ workspaceId: "w", alerts, log: () => {}, tenantId: () => "acme", systemId: () => undefined, tip: () => ({ seq: 3, hash: "abc" }), silenceRules: parseSilenceRules(rules), now: () => new Date(clock.t) });
  };
  const flush = () => sleep(20);

  it("tells people once when records stop, and again when they resume", async () => {
    const clock = { t: Date.UTC(2026, 10, 18, 12, 0) };
    const sent: WitnessAlert[] = [];
    const m = make("30", clock, sent);
    m.seed(entry("model_request", new Date(clock.t - 5 * 60_000).toISOString()));
    clock.t += 20 * 60_000; m.check(); await flush();
    assert.equal(sent.length, 0, "25 minutes of quiet is under the limit");
    clock.t += 15 * 60_000; m.check(); await flush();
    assert.equal(sent.length, 1);
    assert.equal(sent[0]!.title, "No records from your AI apps");
    assert.match(sent[0]!.detail, /going around Witness/);
    assert.equal(m.silenceStatus().silent, true);
    clock.t += 60 * 60_000; m.check(); await flush();
    assert.equal(sent.length, 1, "no repeat while it stays quiet");
    m.onSealed(entry("model_request", new Date(clock.t).toISOString(), 4)); await flush();
    assert.equal(sent.length, 2);
    assert.equal(sent[1]!.title, "Records are arriving again");
    assert.equal(m.silenceStatus().silent, false);
  });

  it("is not ended by someone signing in, and counts from the last real call after a restart", async () => {
    const clock = { t: Date.UTC(2026, 10, 18, 12, 0) };
    const sent: WitnessAlert[] = [];
    const m = make("30", clock, sent);
    m.seed(entry("model_response", new Date(clock.t - 3 * 3_600_000).toISOString()));
    m.check(); await flush();
    assert.equal(sent.length, 1, "three hours since the last call is already silent at start");
    m.onSealed(entry("console_sign_in", new Date(clock.t).toISOString(), 9)); await flush();
    assert.equal(sent.length, 1, "a sign-in is not traffic");
    assert.equal(m.silenceStatus().silent, true);
  });

  it("uses the limit for the hour", async () => {
    const clock = { t: Date.UTC(2026, 10, 18, 2, 0) };
    const sent: WitnessAlert[] = [];
    const m = make("60@23-6,360", clock, sent);
    m.seed(entry("model_request", new Date(clock.t - 30 * 60_000).toISOString()));
    clock.t += 45 * 60_000; m.check(); await flush();
    assert.equal(sent.length, 1, "75 minutes quiet at 02:45 UTC is over the night limit of 60");
    const day = { t: Date.UTC(2026, 10, 18, 14, 0) };
    const sent2: WitnessAlert[] = [];
    const d = make("60@23-6,360", day, sent2);
    d.seed(entry("model_request", new Date(day.t - 75 * 60_000).toISOString()));
    d.check(); await flush();
    assert.equal(sent2.length, 0, "75 minutes quiet at 14:00 UTC is fine: the daytime limit is 360");
  });
});

describe("the AI provider key", () => {
  it("spots a key that cannot be right without calling anyone, and never repeats the key", () => {
    const hex = "ab".repeat(32);
    assert.match(keyShapeProblem("anthropic", hex)!, /does not look like an Anthropic key/);
    assert.ok(!keyShapeProblem("anthropic", hex)!.includes(hex));
    assert.equal(keyShapeProblem("anthropic", "sk-ant-api03-abc"), null);
    assert.match(keyShapeProblem("openai", "nope")!, /start with "sk-"/);
    assert.equal(keyShapeProblem("openai", "sk-proj-abc"), null);
    assert.match(keyShapeProblem("anthropic", "sk-ant-a b")!, /space/);
    assert.equal(keyShapeProblem("unknown", "whatever"), null, "no guessing for providers it does not know");
    assert.equal(providerKind("https://api.anthropic.com"), "anthropic");
    assert.equal(providerKind("https://api.openai.com/v1"), "openai");
    assert.equal(providerKind("https://models.internal.example", "anthropic"), "anthropic");
    assert.equal(providerKind("https://models.internal.example"), "unknown");
  });

  it("asks the provider's free model list whether it accepts the key", async () => {
    const seen: { url: string; headers: Record<string, string> }[] = [];
    const answer = (status: number) => (async (url: unknown, init: RequestInit) => { seen.push({ url: String(url), headers: init.headers as Record<string, string> }); return new Response("{}", { status }); }) as typeof fetch;
    assert.equal((await probeProviderKey({ upstream: "https://api.anthropic.com", key: "sk-ant-x", kind: "anthropic", fetch: answer(200) })).state, "ok");
    assert.equal(seen[0]!.url, "https://api.anthropic.com/v1/models");
    assert.equal(seen[0]!.headers["x-api-key"], "sk-ant-x");
    assert.equal((await probeProviderKey({ upstream: "https://api.openai.com", key: "sk-x", kind: "openai", fetch: answer(401) })).state, "rejected");
    assert.equal(seen[1]!.headers.Authorization, "Bearer sk-x");
    assert.equal((await probeProviderKey({ upstream: "https://api.openai.com", key: "sk-x", kind: "openai", fetch: answer(500) })).state, "unknown");
    assert.equal((await probeProviderKey({ upstream: "https://api.openai.com", key: "sk-x", kind: "openai", fetch: (async () => { throw new Error("ENOTFOUND"); }) as typeof fetch })).state, "unknown");
    assert.equal((await probeProviderKey({ upstream: "https://x.example", key: "k", kind: "unknown" })).state, "unknown");
  });
});

describe("who answered, and a key the provider refuses", () => {
  it("labels every answer, and tells people when the provider refuses the gateway's own key", async () => {
    const provider = http.createServer((req, res) => { req.resume(); req.on("end", () => { res.writeHead(401, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "x" })); }); });
    await new Promise<void>((r) => provider.listen(0, "127.0.0.1", () => r()));
    const upstream = `http://127.0.0.1:${(provider.address() as { port: number }).port}`;
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-monitor-"));
    const alertFile = path.join(root, "alerts.jsonl");
    const lines: string[] = [];
    const server = new WitnessServer({
      workspaces: [{ id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "agent", key: "agent-key-0123456789ab" }, { role: "auditor", key: "auditor-key-0123456789" }],
        proxy: { port: 0, upstream, upstreamKey: "ab".repeat(32), provider: "anthropic" }, alerts: [{ type: "file", path: alertFile }] }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key-0123456789abcdef", log: (l) => lines.push(l),
      providerFetch: (async () => new Response("{}", { status: 401 })) as typeof fetch,
    });
    const started = await server.start();
    const gateway = `http://127.0.0.1:${started.proxyPorts.acme}`;
    const call = (key: string) => fetch(`${gateway}/v1/messages`, { method: "POST", headers: { "Content-Type": "application/json", "x-witness-key": key }, body: JSON.stringify({ model: "claude-x", messages: [{ role: "user", content: "hi" }] }) });
    try {
      // At start-up: the key's shape is wrong (a 64-character string, not an Anthropic key), found without any call.
      assert.ok(lines.some((l) => /WARNING: the AI provider key held by the gateway looks wrong/.test(l) && /sk-ant-/.test(l)), lines.join("\n"));
      assert.ok(!lines.join("\n").includes("ab".repeat(32)), "the key is never logged");
      await sleep(2500); // the start-up check asks the provider (answered 401 by the stand-in)

      const refusedByGateway = await call("wrong-key-0123456789abcd");
      assert.equal(refusedByGateway.status, 401);
      assert.equal(refusedByGateway.headers.get("x-witness-source"), "gateway", "Witness's own refusal says so");

      const throughToProvider = await call("agent-key-0123456789ab");
      assert.equal(throughToProvider.status, 401);
      assert.equal(throughToProvider.headers.get("x-witness-source"), "provider", "the provider's 401 is labelled as the provider's, not the gateway's");

      const status = await (await fetch(`http://127.0.0.1:${started.port}/api/status?workspace=acme`, { headers: { Authorization: "Bearer auditor-key-0123456789" } })).json() as { providerKey: { configured: boolean; state: string; problem?: string; rejectedCalls: number; provider: string } };
      assert.equal(status.providerKey.configured, true);
      assert.equal(status.providerKey.provider, "Anthropic");
      assert.equal(status.providerKey.state, "rejected");
      assert.match(status.providerKey.problem!, /does not look like an Anthropic key/);
      assert.ok(status.providerKey.rejectedCalls >= 1);
      assert.ok(!JSON.stringify(status).includes("ab".repeat(32)));

      await sleep(300);
      const alerts = fs.readFileSync(alertFile, "utf-8").trim().split("\n").map((l) => JSON.parse(l) as WitnessAlert);
      assert.ok(alerts.some((a) => a.title === "The AI provider key in Witness looks wrong"), "told at start-up");
      assert.equal(alerts.filter((a) => a.title === "The AI provider refused Witness's key").length, 1, "told about the refusal once, not on every call");
      assert.ok(alerts.every((a) => a.severity === "critical" && a.agentId === "witness"));
    } finally {
      await server.stop();
      provider.close();
    }
  });

  it("a provider answer is not blamed on the gateway when the app brings its own key", async () => {
    const provider = http.createServer((req, res) => { req.resume(); req.on("end", () => { res.writeHead(401, { "Content-Type": "application/json" }); res.end("{}"); }); });
    await new Promise<void>((r) => provider.listen(0, "127.0.0.1", () => r()));
    const upstream = `http://127.0.0.1:${(provider.address() as { port: number }).port}`;
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-monitor2-"));
    const alertFile = path.join(root, "alerts.jsonl");
    const server = new WitnessServer({
      workspaces: [{ id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "agent", key: "agent-key-0123456789ab" }], proxy: { port: 0, upstream }, alerts: [{ type: "file", path: alertFile }] }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key-0123456789abcdef", log: () => {},
    });
    const started = await server.start();
    try {
      const r = await fetch(`http://127.0.0.1:${started.proxyPorts.acme}/v1/messages`, { method: "POST", headers: { "Content-Type": "application/json", "x-witness-key": "agent-key-0123456789ab", "x-api-key": "the-apps-own-key" }, body: JSON.stringify({ model: "m", messages: [] }) });
      assert.equal(r.status, 401);
      assert.equal(r.headers.get("x-witness-source"), "provider");
      await sleep(300);
      assert.ok(!fs.existsSync(alertFile) || !fs.readFileSync(alertFile, "utf-8").includes("refused Witness's key"), "the app's own key problem is the app's, not an alert about Witness");
    } finally { await server.stop(); provider.close(); }
  });
});

describe("email alerts and silence settings", () => {
  const alert: WitnessAlert = { id: "a", at: "2026-11-18T00:00:00Z", severity: "critical", title: "Something happened", detail: "Details here.", operation: "x", agentId: "witness", sessionId: "s", tenantId: "acme", riskScore: 0, findings: [], evidence: { seq: 7, hash: "h" }, dashboardUrl: "https://witness.example/console/" };

  it("emails every address, with the console link, and only fails when none could be reached", async () => {
    const sent: { to: string; subject: string; text: string }[] = [];
    const d = emailDestination(["a@example.org", "b@example.org"], async (m) => { sent.push(m); });
    await d.send(alert);
    assert.deepEqual(sent.map((m) => m.to), ["a@example.org", "b@example.org"]);
    assert.match(sent[0]!.subject, /^\[Witness: urgent\] Something happened$/);
    assert.match(sent[0]!.text, /Console: https:\/\/witness\.example\/console\//);
    assert.ok(!/Agent:/.test(sent[0]!.text), "Witness's own alerts name no agent");
    const half = emailDestination(["good@example.org", "bad@example.org"], async (m) => { if (m.to.startsWith("bad")) throw new Error("550 no such user"); });
    await half.send(alert);
    await assert.rejects(emailDestination(["bad@example.org"], async () => { throw new Error("550 no such user"); }).send(alert), /550 no such user/);
    assert.throws(() => destinationFromConfig({ type: "email", to: ["a@example.org"] }), /need email sending/);
  });

  it("refuses a silence setting it cannot read, naming the workspace", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-silence-"));
    assert.throws(() => new WitnessServer({ workspaces: [{ id: "acme", dataDir: root, policy: { ...starter, tenantId: "acme" }, silenceAlert: "soon" }], port: 0, apiKey: "admin-key-0123456789abcdef", log: () => {} }), /Workspace acme: silence alert: Cannot read "soon"/);
  });
});
