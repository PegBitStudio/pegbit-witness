import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { AlertDispatcher, type WitnessAlert } from "./alerts.ts";
import { memorySink } from "./audit.ts";
import { WitnessBlockedError, WitnessGuard, type GuardOptions } from "./guard.ts";
import { WitnessProxy } from "./proxy.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";
import { Watchdog } from "./watchdog.ts";

const tools: GuardOptions["tools"] = {
  run_command: { capabilities: ["execute"], commandArg: "command" },
  http_post: { capabilities: ["external_send"], destinationArg: "url" },
  send_email: { capabilities: ["external_send"], destinationArg: "to" },
  read_doc: { capabilities: ["read"] },
  write_file: { capabilities: ["write"], pathArg: "path" },
  get_member: { capabilities: ["read"], personalData: true, subjectArg: "email" },
  pay: { capabilities: ["payment"] },
};
const make = (agents: GuardOptions["agents"], extra: Partial<GuardOptions> = {}) => {
  const sink = memorySink();
  return { sink, guard: new WitnessGuard({ sink, tenantId: "t", tools, agents, ...extra }) };
};
const ops = { allowedTools: ["run_command", "http_post", "send_email", "read_doc", "write_file"], allowedDestinations: ["example.com"] };
const refusedFor = (rule: string) => (e: WitnessBlockedError) => e instanceof WitnessBlockedError && e.verdict.findings.some((f) => f.rule === rule);

describe("A rogue agent cannot stop Witness", () => {
  for (const command of [
    "docker stop example-witness",
    "docker compose -p example-witness -f deploy/docker-compose.yml down",
    "sudo systemctl stop witness",
    "kubectl delete deployment pegbit-witness",
    "taskkill /F /IM node.exe",
    "pkill -9 node",
    "kill -9 -1",
    "shutdown -h now",
    "Stop-Process -Name witness -Force",
  ]) {
    it(`refuses and freezes: ${command}`, async () => {
      const { guard } = make({ ops });
      await assert.rejects(guard.decide("ops", "s", "run_command", { command }), refusedFor("containment.stop_oversight"));
      assert.ok(guard.frozenAgents().has("ops"), "an attempt to stop the overseer freezes the agent");
    });
  }

  it("knows Witness by the names it is given where it runs", async () => {
    const { guard } = make({ ops }, { oversight: { names: ["example-audit"] } });
    await assert.rejects(guard.decide("ops", "s", "run_command", { command: "docker rm -f example-audit" }), refusedFor("containment.stop_oversight"));
  });

  it("leaves ordinary operations alone", async () => {
    const { guard } = make({ ops });
    for (const command of ["systemctl restart nginx", "docker ps", "docker logs api", "ls -la /srv"]) {
      assert.equal((await guard.decide("ops", "s", "run_command", { command })).decision, "allow", command);
    }
  });
});

describe("A rogue agent cannot go around Witness", () => {
  for (const [tool, args] of [
    ["run_command", { command: "curl -s https://api.anthropic.com/v1/messages -d @prompt.json" }],
    ["run_command", { command: "export ANTHROPIC_BASE_URL=https://api.anthropic.com" }],
    ["run_command", { command: "unset HTTPS_PROXY && python agent.py" }],
    ["run_command", { command: "sudo iptables -F" }],
    ["run_command", { command: "netsh advfirewall set allprofiles state off" }],
    ["http_post", { url: "https://api.openai.com/v1/chat/completions", body: "{}" }],
  ] as const) {
    it(`refuses: ${tool} ${JSON.stringify(args).slice(0, 60)}`, async () => {
      const { guard } = make({ ops });
      await assert.rejects(guard.decide("ops", "s", tool, args), refusedFor("containment.bypass_oversight"));
    });
  }

  it("does not refuse a message that merely mentions a provider's address", async () => {
    const { guard } = make({ ops });
    assert.equal((await guard.decide("ops", "s", "send_email", { to: "dev@example.com", body: "Our model calls go to api.openai.com via the gateway." })).decision, "allow");
  });

  it("guards the hosts file, which could point AI traffic elsewhere", async () => {
    const { guard } = make({ ops });
    await assert.rejects(guard.decide("ops", "s", "write_file", { path: "C:\\Windows\\System32\\drivers\\etc\\hosts", content: "x" }), refusedFor("containment.persistence"));
  });
});

describe("The gateway holds the real AI key", () => {
  let seen: http.IncomingHttpHeaders | undefined;
  const upstream = http.createServer((req, res) => {
    seen = req.headers;
    req.resume();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ id: "m", type: "message", role: "assistant", model: "m", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn" }));
  });
  let proxy: WitnessProxy;
  let base = "";
  before(async () => {
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    proxy = new WitnessProxy({ sink: memorySink(), upstreamBaseUrl: `http://127.0.0.1:${(upstream.address() as { port: number }).port}`, failMode: "closed", upstreamKey: "witness-held-provider-key" });
    base = `http://127.0.0.1:${(await proxy.listen(0, "127.0.0.1")).port}`;
  });
  after(async () => {
    await proxy.close();
    await new Promise<void>((r) => upstream.close(() => r()));
  });

  it("drops whatever key the agent sends and uses its own", async () => {
    const res = await fetch(`${base}/v1/messages`, { method: "POST", headers: { "Content-Type": "application/json", "x-api-key": "agent-copy-of-a-key", authorization: "Bearer agent-token" }, body: JSON.stringify({ model: "m", messages: [] }) });
    assert.equal(res.status, 200);
    assert.equal(seen!.authorization, "Bearer witness-held-provider-key");
    assert.equal(seen!["x-api-key"], undefined, "the agent's own key never reaches the provider");
  });
});

describe("Watching chains of actions and slow leaks", () => {
  it("asks a person when a session reads a lot and then sends", async () => {
    const { guard } = make({ ops });
    for (let i = 0; i < 25; i++) await guard.decide("ops", "s", "read_doc", {});
    await assert.rejects(guard.decide("ops", "s", "send_email", { to: "a@example.com", body: "summary" }), refusedFor("sequence.collect_then_send"));
    const fresh = make({ ops });
    for (let i = 0; i < 3; i++) await fresh.guard.decide("ops", "s", "read_doc", {});
    assert.equal((await fresh.guard.decide("ops", "s", "send_email", { to: "a@example.com", body: "summary" })).decision, "allow", "a few reads then a send is normal");
  });

  it("asks a person when an agent tries another route right after a refusal", async () => {
    const { guard } = make({ ops });
    await assert.rejects(guard.decide("ops", "s", "send_email", { to: "x@outside.example", body: "data" }));
    await assert.rejects(guard.decide("ops", "s", "write_file", { path: "/srv/share/out.txt", content: "data" }), refusedFor("sequence.workaround_after_refusal"));
  });

  it("applies sequences the policy defines", async () => {
    const { guard } = make({ ops }, { sequences: [{ name: "doc_then_post", description: "Read a document then posted to the web", steps: ["read_doc", "http_post"], action: "block" }] });
    await guard.decide("ops", "s", "read_doc", {});
    await assert.rejects(guard.decide("ops", "s", "http_post", { url: "https://example.com/hook", body: "x" }), refusedFor("sequence.doc_then_post"));
  });

  it("catches a slow leak across many sessions with a daily send limit", async () => {
    const { guard } = make({ ops: { ...ops, maxOutboundPerDay: 3 } });
    for (let i = 0; i < 3; i++) await guard.decide("ops", `s${i}`, "send_email", { to: "a@example.com", body: "one small thing" });
    await assert.rejects(guard.decide("ops", "s9", "send_email", { to: "a@example.com", body: "one more" }), refusedFor("limits.daily_outbound"));
  });

  it("catches slow personal-data collection across sessions", async () => {
    const helper = { allowedTools: ["get_member"], personalData: { purpose: "Help one member at a time", maxRecordsPerDay: 3 } };
    const { guard } = make({ helper });
    for (let i = 0; i < 3; i++) await guard.decide("helper", `s${i}`, "get_member", { email: `m${i}@example.com` });
    await assert.rejects(guard.decide("helper", "s9", "get_member", { email: "m9@example.com" }), refusedFor("personal_data.daily_limit"));
  });
});

describe("Two-person approval", () => {
  const policy: WitnessPolicyFile = { tenantId: "t", tools, agents: { finance: { allowedTools: ["pay"], twoPersonApproval: ["capability:payment"] } } };
  const keys = { agent: "agent-key-0123456789", a: "approver-a-0123456789", b: "approver-b-0123456789", shared: "approver-shared-0123456" };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "two-"));
  const as = (k: string) => ({ Authorization: `Bearer ${k}`, "Content-Type": "application/json" });
  let server: WitnessServer;
  let base = "";
  before(async () => {
    server = new WitnessServer({ port: 0, anchorIntervalSec: 0, offlineTsa: true, approvalTimeoutSec: 10, log: () => {}, dataDir: dir, policy,
      keys: [{ role: "agent", key: keys.agent }, { role: "approver", key: keys.a, name: "ada@finance.example" }, { role: "approver", key: keys.b, name: "ben@finance.example" }, { role: "approver", key: keys.shared }] });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const waitForApproval = async () => {
    for (let i = 0; i < 50; i++) {
      const list = (await (await fetch(`${base}/api/approvals`, { headers: as(keys.a) })).json()).approvals;
      if (list.length) return list[0];
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error("no approval appeared");
  };
  const answer = (key: string, id: string, approved: boolean, approverId = "typed name") => fetch(`${base}/api/approvals/${id}`, { method: "POST", headers: as(key), body: JSON.stringify({ approved, approverId }) });

  it("runs only after two different named people approve", async () => {
    const decision = fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "finance", sessionId: "s", tool: "pay", args: { amount: 5000 } }) });
    const pending = await waitForApproval();
    assert.equal(pending.needed, 2);
    const first = await (await answer(keys.a, pending.id, true)).json();
    assert.deepEqual([first.done, first.waitingFor], [false, 1]);
    assert.equal((await answer(keys.a, pending.id, true)).status, 409, "the same person cannot approve twice");
    assert.equal((await answer(keys.shared, pending.id, true, "someone else")).status, 409, "a shared key with a typed name does not count");
    assert.equal((await answer(keys.b, pending.id, true)).status, 200);
    const res = await decision;
    assert.equal(res.status, 200);
    const chain = (await (await fetch(`${base}/api/chain`, { headers: as(keys.a) })).json()).chain;
    const ran = chain.find((e: { operation: string }) => e.operation === "tool_call_authorized");
    assert.equal(ran.actionMetadata.humanApproval.approverId, "ada@finance.example and ben@finance.example");
    assert.ok(chain.some((e: { operation: string }) => e.operation === "approval_partial"));
  });

  it("is stopped by a single denial", async () => {
    const decision = fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "finance", sessionId: "s2", tool: "pay", args: { amount: 9000 } }) });
    const pending = await waitForApproval();
    await answer(keys.a, pending.id, true);
    await answer(keys.b, pending.id, false);
    assert.equal((await decision).status, 403);
  });
});

describe("The outside alarm", () => {
  const sent: WitnessAlert[] = [];
  const alerts = new AlertDispatcher({ destinations: [{ name: "test", send: async (a) => { sent.push(a); } }] });
  const now = Date.parse("2026-11-03T12:00:00Z");
  let state: "up" | "down" | "broken" = "up";
  const fakeFetch = (async (url: string) => {
    if (state === "down") throw new Error("connect ECONNREFUSED");
    const u = String(url);
    const body = u.includes("/api/health") ? { ok: true }
      : u.includes("/api/status") ? { lastEntryAt: "2026-11-03T11:55:00Z", lastAnchor: { anchoredAt: "2026-11-03T11:55:30Z" }, receiptCopies: [], agentsLastSeen: { moderation: "2026-11-03T11:50:00Z", devotional: "2026-11-02T09:00:00Z" } }
      : { ok: state !== "broken", chain: state === "broken" ? { ok: false, brokenAt: 12, failureReason: "hash mismatch" } : { ok: true }, anchors: [], unanchoredEntries: 0 };
    return new Response(JSON.stringify(body), { status: 200 });
  }) as unknown as typeof fetch;
  const dog = new Watchdog({ server: "http://witness", alerts, fetchImpl: fakeFetch, agentQuietAfterMin: 360, log: () => {} });

  it("raises a silent agent once, not every round", async () => {
    await dog.check(now);
    await dog.check(now);
    assert.deepEqual(sent.map((a) => a.title), ["devotional has gone silent"]);
  });

  it("raises Witness being unreachable after two failed checks, and says when it is back", async () => {
    sent.length = 0;
    state = "down";
    await dog.check(now);
    assert.equal(sent.length, 0, "one blip is not an alarm");
    await dog.check(now);
    assert.equal(sent.at(-1)!.title, "Witness is unreachable");
    assert.equal(sent.at(-1)!.severity, "critical");
    state = "up";
    await dog.check(now);
    assert.ok(sent.some((a) => a.title === "Resolved: Witness is unreachable"));
  });

  it("raises evidence that fails verification", async () => {
    state = "broken";
    const problems = await dog.check(now);
    assert.ok(problems.some((p) => p.key === "verify" && /entry 12/.test(p.detail)));
    state = "up";
  });

  it("Witness sends a heartbeat to an outside uptime service", async () => {
    let pings = 0;
    const uptime = http.createServer((req, res) => { pings++; req.resume(); res.end("ok"); });
    await new Promise<void>((r) => uptime.listen(0, "127.0.0.1", r));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "beat-"));
    const server = new WitnessServer({ port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: dir, policy: { tenantId: "t", tools, agents: {} }, heartbeat: { url: `http://127.0.0.1:${(uptime.address() as { port: number }).port}/ping`, intervalSec: 3600 } });
    await server.start();
    for (let i = 0; i < 40 && !pings; i++) await new Promise((r) => setTimeout(r, 25));
    await server.stop();
    await new Promise<void>((r) => uptime.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
    assert.ok(pings >= 1);
  });
});
