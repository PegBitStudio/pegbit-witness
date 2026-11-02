import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { seal } from "./audit.ts";
import type { AuditEntry, SealedEntry } from "./contract.ts";
import { IndexedEvidenceStore } from "./evidence-store.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";

const tmp = (p: string) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const basePolicy: WitnessPolicyFile = {
  tenantId: "bank",
  systemId: "loans",
  tools: { search: { capabilities: ["read"] }, send: { capabilities: ["external_send"], destinationArg: "to" } },
  agents: { analyst: { allowedTools: ["search"] } },
  decoys: ["AKIASECRETDECOY12345"],
};

describe("Workspaces, keys and policy editing", () => {
  const dirA = tmp("ws-a-"), dirB = tmp("ws-b-");
  let server: WitnessServer;
  let base = "";
  const admin = { Authorization: "Bearer admin-key", "Content-Type": "application/json" };
  const keyA = { Authorization: "Bearer key-a", "Content-Type": "application/json" };

  before(async () => {
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key", log: () => {},
      workspaces: [
        { id: "bank-loans", name: "Bank · Loans", dataDir: dirA, policy: basePolicy, apiKey: "key-a" },
        { id: "insurer-claims", name: "Insurer · Claims", dataDir: dirB, policy: { ...basePolicy, tenantId: "insurer", systemId: "claims" }, apiKey: "key-b" },
      ],
    });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  });

  it("lists every workspace for the admin key, and only its own for a workspace key", async () => {
    const all = await (await fetch(`${base}/api/workspaces`, { headers: admin })).json();
    assert.deepEqual(all.workspaces.map((w: any) => w.id), ["bank-loans", "insurer-claims"]);
    const own = await (await fetch(`${base}/api/workspaces`, { headers: keyA })).json();
    assert.deepEqual(own.workspaces.map((w: any) => w.id), ["bank-loans"]);
  });

  it("keeps workspaces apart: a workspace key cannot read or act in another", async () => {
    assert.equal((await fetch(`${base}/api/chain?workspace=insurer-claims`, { headers: keyA })).status, 403);
    const decide = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: keyA, body: JSON.stringify({ workspace: "insurer-claims", agentId: "analyst", sessionId: "s", tool: "search", args: {} }) });
    assert.equal(decide.status, 403);
    const ok = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: keyA, body: JSON.stringify({ agentId: "analyst", sessionId: "s", tool: "search", args: {} }) });
    assert.equal(ok.status, 200);
    assert.equal(server.workspaces.get("insurer-claims")!.count() > 1, false, "nothing recorded in the other workspace");
  });

  it("starts each workspace at policy version 1", async () => {
    const p = await (await fetch(`${base}/api/policy?workspace=bank-loans`, { headers: admin })).json();
    assert.equal(p.version, 1);
    assert.equal(p.decoys, undefined);
    assert.equal(p.decoyCount, 1);
  });

  it("applies a policy edit at once, seals it with who and why, and keeps the decoys", async () => {
    const current = await (await fetch(`${base}/api/policy?workspace=bank-loans`, { headers: admin })).json();
    const next = { tenantId: current.tenantId, systemId: current.systemId, tools: current.tools, agents: { ...current.agents, analyst: { allowedTools: ["search", "send"], allowedDestinations: ["bank.example"] } } };
    const r = await fetch(`${base}/api/policy?workspace=bank-loans`, { method: "PUT", headers: admin, body: JSON.stringify({ policy: next, actor: "ciso@bank.example", reason: "Allow summaries to the risk team" }) });
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.version, 2);

    const ws = server.workspaces.get("bank-loans")!;
    const decided = await ws.guard.decide("analyst", "s2", "send", { to: "risk@bank.example", body: "summary" });
    assert.equal(decided.decision, "allow", "the new rule is live");
    const sealed = (await ws.readChain()).find((e) => e.operation === "policy_changed" && e.summary.includes("v2"))!;
    assert.match(sealed.summary, /ciso@bank\.example: Allow summaries to the risk team/);
    assert.equal(ws.policy.decoys?.[0], "AKIASECRETDECOY12345", "decoys kept though the console never sees them");
  });

  it("rejects invalid edits and tenant changes", async () => {
    const bad = await fetch(`${base}/api/policy?workspace=bank-loans`, { method: "PUT", headers: admin, body: JSON.stringify({ policy: { tenantId: "other", tools: { x: { capabilities: ["fly"] } }, agents: {} }, actor: "a", reason: "b" }) });
    assert.equal(bad.status, 400);
    const msg = (await bad.json()).error;
    assert.match(msg, /unknown capability "fly"/);
    assert.match(msg, /tenantId cannot change/);
    const noReason = await fetch(`${base}/api/policy?workspace=bank-loans`, { method: "PUT", headers: admin, body: JSON.stringify({ policy: basePolicy, actor: "a", reason: "" }) });
    assert.equal(noReason.status, 400);
  });

  it("lists policy history without exposing policies or decoys", async () => {
    const h = await (await fetch(`${base}/api/policy/history?workspace=bank-loans`, { headers: admin })).json();
    assert.equal(h.versions.length, 2);
    assert.equal(JSON.stringify(h).includes("AKIASECRETDECOY"), false);
    assert.equal(h.versions[1].prevRecordHash, h.versions[0].recordHash, "history is hash-chained");
  });

  it("keeps an edited policy across a restart", async () => {
    await server.stop();
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key", log: () => {},
      workspaces: [{ id: "bank-loans", dataDir: dirA, policy: basePolicy, apiKey: "key-a" }],
    });
    base = `http://127.0.0.1:${(await server.start()).port}`;
    const ws = server.workspaces.get("bank-loans")!;
    assert.equal(ws.policyVersion, 2);
    assert.deepEqual(ws.policy.agents.analyst!.allowedTools, ["search", "send"]);
  });

  it("imports vendor audit records once, with the vendor's own fields", async () => {
    const records = [
      { id: "evt_1", timestamp: "2026-10-30T09:00:00Z", actor: { email: "ann@bank.example" }, action: "file.upload", resource: "q3.xlsx" },
      { id: "evt_2", created_at: 1793350000, user_email: "bo@bank.example", event_type: "gpt.create" },
    ];
    const first = await (await fetch(`${base}/v1/import`, { method: "POST", headers: admin, body: JSON.stringify({ source: "chatgpt-enterprise", records, importedBy: "it-admin" }) })).json();
    assert.equal(first.imported, 2);
    const again = await (await fetch(`${base}/v1/import`, { method: "POST", headers: admin, body: JSON.stringify({ source: "chatgpt-enterprise", records }) })).json();
    assert.equal(again.imported, 0);
    assert.equal(again.duplicates, 2);
    const chain = await server.readChain();
    const e = chain.find((x) => x.operation === "vendor_event")!;
    assert.equal(e.subjectId, "ann@bank.example");
    assert.equal(e.at, "2026-10-30T09:00:00.000Z");
    assert.match(e.summary, /chatgpt-enterprise: file\.upload on q3\.xlsx by ann@bank\.example/);
  });

  it("produces an auditor PDF", async () => {
    const r = await fetch(`${base}/api/report.pdf`, { headers: admin });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), "application/pdf");
    const pdf = Buffer.from(await r.arrayBuffer());
    const text = pdf.toString("latin1");
    assert.ok(text.startsWith("%PDF-1.4"));
    assert.ok(text.trimEnd().endsWith("%%EOF"));
    assert.match(text, /AI Evidence & Assurance Report/);
    assert.match(text, /Human oversight/);
    assert.equal(text.includes("AKIASECRETDECOY"), false, "decoys never appear in reports");
    // The cross-reference table must point at real objects.
    const xref = Number(/startxref\n(\d+)/.exec(text)![1]);
    assert.equal(text.slice(xref, xref + 4), "xref");
  });
});

describe("Large evidence logs", () => {
  it("indexes 50,000 entries and pages through them without loading the log", async () => {
    const dir = tmp("ws-big-");
    const file = path.join(dir, "evidence.jsonl");
    const lines: string[] = [];
    let prev: SealedEntry | null = null;
    for (let i = 0; i < 50_000; i++) {
      const entry: AuditEntry = { traceId: `t${i % 50}`, at: new Date(1793000000000 + i * 1000).toISOString(), subjectId: `agent-${i % 7}`, tenantId: "bank", operation: i % 10 === 0 ? "tool_call_blocked" : "tool_call_authorized", summary: `action ${i}`, outcome: "ok" };
      prev = await seal(entry, prev);
      lines.push(JSON.stringify(prev));
    }
    fs.writeFileSync(file, lines.join("\n") + "\n");

    const store = new IndexedEvidenceStore(file, 5000);
    const t0 = performance.now();
    let seen = 0;
    await store.init(() => { seen++; });
    const initMs = performance.now() - t0;
    assert.equal(store.count(), 50_000);
    assert.equal(seen, 50_000);

    const old = await store.range(100, 104);
    assert.deepEqual(old.map((e) => e.seal.seq), [100, 101, 102, 103, 104]);
    const recent = await store.recent(3);
    assert.deepEqual(recent.map((e) => e.seal.seq), [49_997, 49_998, 49_999]);

    const next = await seal({ traceId: "x", at: new Date().toISOString(), subjectId: "a", tenantId: "bank", operation: "tool_call_authorized", summary: "new", outcome: "ok" }, recent[2]!);
    await store.append(next);
    assert.equal((await store.range(50_000, 50_000))[0]!.summary, "new");
    assert.equal((await store.range(49_000, 49_000))[0]!.seal.seq, 49_000);
    assert.ok(initMs < 15_000, `indexing took ${Math.round(initMs)} ms`);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
