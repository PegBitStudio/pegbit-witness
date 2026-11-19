// Per-feature call limits for model-only customers.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { limitFor, ModelLimiter, validateModelLimits } from "./model-limits.ts";
import { validatePolicy } from "./workspace.ts";
import { WitnessServer } from "./server.ts";
import { starterPolicy } from "./starters.ts";

describe("model limits: the counting", () => {
  it("counts per minute and per day, and says when to try again", () => {
    let t = 1_000_000_000_000;
    const l = new ModelLimiter(() => t);
    const limit = { perMinute: 2, perDay: 3 };
    assert.equal(l.check("a", limit), null);
    l.record("a"); t += 1000; l.record("a");
    const v = l.check("a", limit)!;
    assert.equal(v.window, "minute");
    assert.equal(v.count, 2);
    assert.ok(v.retryAfterSec >= 58 && v.retryAfterSec <= 60);
    t += 61_000; assert.equal(l.check("a", limit), null, "a minute later it is allowed again");
    l.record("a");
    assert.equal(l.check("a", limit)!.window, "day", "the daily limit of 3 is now reached");
    t += 86_400_000; assert.equal(l.check("a", limit), null, "a day later it is allowed again");
  });

  it("counts each feature on its own, and * covers the ones not listed", () => {
    const l = new ModelLimiter();
    const limits = { summaries: { perMinute: 1 }, "*": { perMinute: 5 } };
    assert.equal(limitFor(limits, "summaries")!.perMinute, 1);
    assert.equal(limitFor(limits, "other")!.perMinute, 5);
    assert.equal(limitFor(undefined, "x"), undefined);
    l.record("summaries");
    assert.ok(l.check("summaries", limitFor(limits, "summaries")));
    assert.equal(l.check("other", limitFor(limits, "other")), null);
  });

  it("counts calls from the evidence after a restart (record with a past time)", () => {
    const l = new ModelLimiter();
    l.record("a", Date.now() - 1000);
    assert.ok(l.check("a", { perMinute: 1 }));
    l.record("b", Date.now() - 2 * 86_400_000);
    assert.equal(l.check("b", { perDay: 1 }), null, "older than a day does not count");
  });

  it("rejects limits that cannot be right, in plain words", () => {
    assert.deepEqual(validateModelLimits(undefined), []);
    assert.deepEqual(validateModelLimits({ summaries: { perMinute: 30, perDay: 2000 } }), []);
    assert.match(validateModelLimits({ s: {} })[0]!, /needs perMinute and\/or perDay/);
    assert.match(validateModelLimits({ s: { perMinute: 0 } })[0]!, /whole number above 0/);
    assert.match(validateModelLimits({ s: { perMinute: 1, perDay: 5000 } })[0]!, /can never be reached/);
    assert.match(validateModelLimits([])[0]!, /must be an object/);
    const p = { ...starterPolicy("model-only", "acme"), modelLimits: { s: { perDay: -1 } } };
    assert.ok(validatePolicy(p).some((e) => /perDay/.test(e)));
  });
});

describe("model limits: through the gateway", () => {
  async function run(mode: "enforce" | "watch") {
    const provider = http.createServer((req, res) => { req.resume(); req.on("end", () => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ model: "m", content: [{ type: "text", text: "ok" }] })); }); });
    await new Promise<void>((r) => provider.listen(0, "127.0.0.1", () => r()));
    const upstream = `http://127.0.0.1:${(provider.address() as { port: number }).port}`;
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-limits-"));
    const policy = { ...starterPolicy("model-only", "acme"), mode, modelLimits: { summaries: { perMinute: 2 } } };
    const server = new WitnessServer({
      workspaces: [{ id: "acme", dataDir: path.join(root, "acme"), policy, keys: [{ role: "agent", key: "agent-key-0123456789ab" }, { role: "auditor", key: "auditor-key-0123456789" }], proxy: { port: 0, upstream } }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key-0123456789abcdef", log: () => {},
    });
    const started = await server.start();
    const call = (feature: string) => fetch(`http://127.0.0.1:${started.proxyPorts.acme}/v1/messages`, { method: "POST", headers: { "Content-Type": "application/json", "x-witness-key": "agent-key-0123456789ab", "x-system-id": feature }, body: JSON.stringify({ model: "m", messages: [] }) });
    const evidence = async () => (await (await fetch(`http://127.0.0.1:${started.port}/api/chain?workspace=acme&limit=100`, { headers: { Authorization: "Bearer auditor-key-0123456789" } })).json()) as { chain?: { operation: string; systemId?: string; summary: string; outcome: string }[] };
    return { call, evidence, stop: async () => { await server.stop(); provider.close(); } };
  }

  it("enforce: the third call in a minute is refused by the gateway, sealed, and other features are untouched", async () => {
    const t = await run("enforce");
    try {
      assert.equal((await t.call("summaries")).status, 200);
      assert.equal((await t.call("summaries")).status, 200);
      const refused = await t.call("summaries");
      assert.equal(refused.status, 429);
      assert.equal(refused.headers.get("x-witness-source"), "gateway");
      assert.ok(Number(refused.headers.get("retry-after")) >= 1);
      assert.equal(((await refused.json()) as { error: { type: string } }).error.type, "witness_rate_limited");
      assert.equal((await t.call("drafting")).status, 200, "a feature with no limit is not affected");
      const ev = (await t.evidence()).chain ?? [];
      const sealed = ev.filter((e) => e.operation === "model_limit_exceeded");
      assert.equal(sealed.length, 1);
      assert.match(sealed[0]!.summary, /Refused: summaries reached its limit of 2 calls per minute/);
      assert.equal(sealed[0]!.systemId, "summaries");
      assert.equal(ev.filter((e) => e.operation === "model_request" && e.systemId === "summaries").length, 2, "the refused call never reached the provider");
    } finally { await t.stop(); }
  });

  it("watch: the call goes through and the evidence says it would have been refused", async () => {
    const t = await run("watch");
    try {
      for (let i = 0; i < 3; i++) assert.equal((await t.call("summaries")).status, 200);
      const ev = (await t.evidence()).chain ?? [];
      const sealed = ev.filter((e) => e.operation === "model_limit_exceeded");
      assert.equal(sealed.length, 1);
      assert.match(sealed[0]!.summary, /Would have been refused \(watch mode\)/);
      assert.equal(ev.filter((e) => e.operation === "model_request").length, 3);
    } finally { await t.stop(); }
  });
});
