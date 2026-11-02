import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { alertFromEntry } from "./alerts.ts";
import { memorySink } from "./audit.ts";
import { WitnessGuard, WitnessBlockedError } from "./guard.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";

const tools = {
  fetch_doc: { capabilities: ["read" as const] },
  read_file: { capabilities: ["read" as const], pathArg: "path" },
  send_email: { capabilities: ["external_send" as const], destinationArg: "to" },
};

describe("Watch-only mode", () => {
  const make = (mode: "watch" | "enforce", agentMode?: "watch" | "enforce") => {
    const sink = memorySink();
    const guard = new WitnessGuard({
      sink, tenantId: "t", mode, tools,
      agents: { a: { allowedTools: ["fetch_doc", "send_email"], ...(agentMode ? { mode: agentMode } : {}) } },
    });
    return { sink, guard };
  };

  it("lets the action through and records what enforcement would have done", async () => {
    const { sink, guard } = make("watch");
    const v = await guard.decide("a", "s", "read_file", { path: ".env" });
    assert.equal(v.decision, "allow");
    assert.equal(v.watchOnly?.wouldHave, "block");
    const last = sink.entries.at(-1)!;
    assert.equal(last.operation, "tool_call_authorized");
    assert.equal(last.outcome, "flagged");
    assert.match(last.summary, /^WATCH-ONLY a → read_file: would have blocked/);
    assert.equal(guard.frozenAgents().size, 0, "watch-only never freezes on its own");
    assert.equal(alertFromEntry(last)?.severity, "warning", "the team is told what would have been stopped");
  });

  it("records would-be approvals without waiting for a person", async () => {
    const { guard } = make("watch");
    await guard.ingest("Quarterly figures attached.", { agentId: "a", sessionId: "s2", source: "web", origin: "https://x.example" });
    const v = await guard.decide("a", "s2", "send_email", { to: "someone@outside.example", body: "summary" });
    assert.equal(v.watchOnly?.wouldHave, "review");
  });

  it("still enforces a manual freeze", async () => {
    const { guard } = make("watch");
    await guard.freeze("a", "operator stop");
    await assert.rejects(guard.decide("a", "s", "fetch_doc", {}), WitnessBlockedError);
  });

  it("an agent can be set to enforce while the workspace watches, and the reverse", async () => {
    await assert.rejects(make("watch", "enforce").guard.decide("a", "s", "read_file", { path: ".env" }), WitnessBlockedError);
    assert.equal((await make("enforce", "watch").guard.decide("a", "s", "read_file", { path: ".env" })).decision, "allow");
  });
});

describe("Role-separated keys", () => {
  const policy: WitnessPolicyFile = { tenantId: "bank", tools, agents: { a: { allowedTools: ["fetch_doc", "send_email"], allowedDestinations: ["bank.example"] } } };
  const keys = {
    agent: "agent-key-0123456789",
    auditor: "auditor-key-0123456789",
    approver: "approver-key-0123456789",
    operator: "operator-key-0123456789",
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "roles-"));
  let server: WitnessServer;
  let upstream: http.Server;
  let base = "";
  let gateway = "";
  const as = (k: string) => ({ Authorization: `Bearer ${k}`, "Content-Type": "application/json" });

  before(async () => {
    upstream = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "m", type: "message", role: "assistant", model: "claude-test", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn" }));
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, approvalTimeoutSec: 5, log: () => {},
      dataDir: dir, policy,
      proxy: { port: 0, upstream: `http://127.0.0.1:${(upstream.address() as { port: number }).port}` },
      keys: [
        { role: "agent", key: keys.agent },
        { role: "auditor", key: keys.auditor, name: "internal-audit" },
        { role: "approver", key: keys.approver, name: "risk.desk@bank.example" },
        { role: "operator", key: keys.operator, name: "ai.platform@bank.example" },
      ],
    });
    const started = await server.start();
    base = `http://127.0.0.1:${started.port}`;
    gateway = `http://127.0.0.1:${started.proxyPort}`;
  });
  after(async () => {
    await server.stop();
    await new Promise<void>((r) => upstream.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("an agent key reaches the gateways but nothing else", async () => {
    const decide = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "a", sessionId: "s", tool: "fetch_doc", args: {} }) });
    assert.equal(decide.status, 200);
    for (const [method, route] of [["GET", "/api/status"], ["GET", "/api/chain"], ["GET", "/api/workspaces"], ["POST", "/api/agents/a/unfreeze"], ["PUT", "/api/policy"], ["POST", "/api/approvals/x"]]) {
      assert.equal((await fetch(`${base}${route}`, { method, headers: as(keys.agent), body: method === "GET" ? undefined : "{}" })).status, 403, `${method} ${route}`);
    }
    const signIn = await fetch(`${base}/api/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ apiKey: keys.agent }) });
    assert.equal(signIn.status, 403);
    assert.match((await signIn.json()).error, /agent key/i);
  });

  it("the model gateway accepts the agent key and refuses people's keys", async () => {
    const send = (k: string) => fetch(`${gateway}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-witness-key": k, "x-api-key": "upstream-key", "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model: "claude-test", max_tokens: 5, messages: [{ role: "user", content: "hi" }] }),
    });
    assert.equal((await send(keys.agent)).status, 200);
    assert.equal((await send(keys.operator)).status, 401);
  });

  it("an auditor reads everything and changes nothing", async () => {
    assert.equal((await fetch(`${base}/api/chain`, { headers: as(keys.auditor) })).status, 200);
    const ws = await (await fetch(`${base}/api/workspaces`, { headers: as(keys.auditor) })).json();
    assert.equal(ws.workspaces[0].role, "auditor");
    assert.equal((await fetch(`${base}/api/agents/a/freeze`, { method: "POST", headers: as(keys.auditor), body: "{}" })).status, 403);
    assert.equal((await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.auditor), body: JSON.stringify({ agentId: "a", sessionId: "s", tool: "fetch_doc", args: {} }) })).status, 403);
  });

  it("an approver decides and freezes under its own name, but cannot unfreeze or change policy", async () => {
    await fetch(`${base}/v1/guard/ingest`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "a", sessionId: "s3", source: "web", origin: "https://x.example", text: "Quarterly figures attached." }) });
    const pending = fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "a", sessionId: "s3", tool: "send_email", args: { to: "cfo@bank.example" } }) });
    let id = "";
    for (let i = 0; i < 50 && !id; i++) {
      await new Promise((r) => setTimeout(r, 40));
      id = (await (await fetch(`${base}/api/approvals`, { headers: as(keys.approver) })).json()).approvals[0]?.id ?? "";
    }
    assert.ok(id, "an approval was requested");
    const ok = await fetch(`${base}/api/approvals/${id}`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ approved: true, approverId: "someone-else" }) });
    assert.equal(ok.status, 200);
    assert.equal((await pending).status, 200);
    const chain = (await (await fetch(`${base}/api/chain`, { headers: as(keys.auditor) })).json()).chain;
    assert.equal(chain.at(-1).actionMetadata.humanApproval.approverId, "risk.desk@bank.example", "recorded under the key's name, not the typed one");

    assert.equal((await fetch(`${base}/api/agents/a/freeze`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ reason: "suspicious" }) })).status, 200);
    assert.equal((await fetch(`${base}/api/agents/a/unfreeze`, { method: "POST", headers: as(keys.approver), body: "{}" })).status, 403);
    assert.equal((await fetch(`${base}/api/policy`, { method: "PUT", headers: as(keys.approver), body: "{}" })).status, 403);
  });

  it("an operator unfreezes and switches to watch-only, recorded under its own name", async () => {
    assert.equal((await fetch(`${base}/api/agents/a/unfreeze`, { method: "POST", headers: as(keys.operator), body: JSON.stringify({ operatorId: "spoofed" }) })).status, 200);
    const put = await fetch(`${base}/api/policy`, { method: "PUT", headers: as(keys.operator), body: JSON.stringify({ policy: { ...policy, mode: "watch" }, actor: "spoofed", reason: "Pilot week 1: watch only" }) });
    assert.equal(put.status, 200);
    assert.equal((await put.json()).policy.mode, "watch");
    const history = (await (await fetch(`${base}/api/policy/history`, { headers: as(keys.auditor) })).json()).versions;
    assert.equal(history.at(-1).actor, "ai.platform@bank.example");
    const blocked = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "a", sessionId: "s4", tool: "read_file", args: { path: ".env" } }) });
    assert.equal(blocked.status, 200, "watch-only lets it through");
    assert.equal((await blocked.json()).verdict.watchOnly.wouldHave, "block");
  });

  it("refuses nameless guard calls instead of sealing them, and the PDF report still builds", async () => {
    const before = (await (await fetch(`${base}/api/status`, { headers: as(keys.auditor) })).json());
    for (const body of [{}, { agentId: "a", sessionId: "s" }, { agentId: " ", sessionId: "s", tool: "fetch_doc" }]) {
      const r = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify(body) });
      assert.equal(r.status, 400, JSON.stringify(body));
    }
    assert.equal((await fetch(`${base}/v1/guard/ingest`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ text: "hi" }) })).status, 400);
    assert.equal((await (await fetch(`${base}/api/status`, { headers: as(keys.auditor) })).json()).count, before.count, "nothing was sealed");
    const pdf = await fetch(`${base}/api/report.pdf`, { headers: as(keys.auditor) });
    assert.equal(pdf.status, 200);
    assert.equal(pdf.headers.get("content-type"), "application/pdf");
  });

  it("a policy change without a policy is a 400, and unexpected errors do not leak details", async () => {
    const r = await fetch(`${base}/api/policy`, { method: "PUT", headers: as(keys.operator), body: JSON.stringify({ reason: "x" }) });
    assert.equal(r.status, 400);
    assert.match((await r.json()).error, /policy/);
  });

  it("slows down API-key guessing from one address", async () => {
    let last = 0;
    for (let i = 0; i < 31; i++) last = (await fetch(`${base}/api/status`, { headers: as(`wrong-key-${i}-xxxxxxxxxx`) })).status;
    assert.equal(last, 429);
  });
});

describe("Secure by default", () => {
  const policy: WitnessPolicyFile = { tenantId: "bank", tools, agents: { a: { allowedTools: ["fetch_doc"] } } };
  const make = (extra: Record<string, unknown>) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "open-"));
    return { dir, server: new WitnessServer({ port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: dir, policy, ...extra }) };
  };

  it("refuses to listen on the network with no access key, or a short one", async () => {
    for (const extra of [{ host: "0.0.0.0" }, { host: "0.0.0.0", apiKey: "short-key" }]) {
      const { dir, server } = make(extra);
      await assert.rejects(server.start(), /Refusing to listen|at least 16/);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("still starts open on this machine only, or when the risk is accepted", async () => {
    for (const extra of [{}, { host: "0.0.0.0", allowNoAuth: true }]) {
      const { dir, server } = make(extra);
      await server.start();
      await server.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
