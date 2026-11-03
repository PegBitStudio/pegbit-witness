import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { memorySink, verifyChain } from "./audit.ts";
import { WitnessGuard, WitnessBlockedError } from "./guard.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";
import { applySuggestions, buildWatchReview } from "./watch-review.ts";

const tools = {
  fetch_doc: { capabilities: ["read" as const] },
  read_file: { capabilities: ["read" as const], pathArg: "path" },
  send_email: { capabilities: ["external_send" as const], destinationArg: "to" },
  search: { capabilities: ["read" as const] },
};

const feedback = (seq: number, label: "real" | "false_alarm", at = new Date().toISOString()) => ({
  operation: "watch_feedback", subjectId: "reviewer", at, metadata: { seq, label }, seal: { seq: 10_000 + seq, hash: "h", prevHash: "p" },
}) as never;

describe("Watch review", () => {
  const policy: WitnessPolicyFile = {
    tenantId: "t", mode: "watch", tools,
    agents: { a: { allowedTools: ["fetch_doc", "send_email"], allowedDestinations: ["home.example"] }, w: { allowedTools: ["*"] } },
  };
  const run = async () => {
    const sink = memorySink();
    const guard = new WitnessGuard({ sink, tenantId: "t", mode: "watch", tools, agents: policy.agents });
    await guard.decide("a", "s", "fetch_doc", {});
    await guard.decide("a", "s", "search", {});                                 // tool outside its list
    await guard.decide("a", "s", "send_email", { to: "pat@partner.example" });   // unapproved destination
    await guard.decide("a", "s", "read_file", { path: ".env" });                // outside list, and a secret
    await guard.decide("ghost", "s", "fetch_doc", {});                           // unknown agent
    await guard.decide("w", "s", "fetch_doc", {});
    await guard.decide("w", "s", "search", {});
    return sink.entries;
  };

  it("lists what was flagged, with nothing reviewed yet and no suggestions but tightening", async () => {
    const r = buildWatchReview(await run(), policy);
    assert.equal(r.totals.flagged, 4);
    assert.equal(r.totals.unreviewed, 4);
    assert.ok(r.items.every((i) => i.mode === "watch"));
    assert.deepEqual(r.suggestions.map((s) => s.kind), ["narrow_wildcard"], "only usage-based tightening without reviews");
    assert.deepEqual(r.suggestions[0]!.value, ["fetch_doc", "search"]);
    assert.ok(r.rules.some((x) => x.rule === "policy.tool_not_allowed" && x.flagged === 2));
  });

  it("turns false alarms into allowances and never allows what was marked real", async () => {
    const entries = await run();
    const seqOf = (tool: string, agent = "a") => entries.find((e) => e.subjectId === agent && e.actionMetadata?.toolName === tool && e.security?.watchOnly)!.seal.seq;
    const marked = [...entries, feedback(seqOf("search"), "false_alarm"), feedback(seqOf("send_email"), "false_alarm"), feedback(seqOf("read_file"), "real"), feedback(seqOf("fetch_doc", "ghost"), "false_alarm")];
    const r = buildWatchReview(marked, policy);
    assert.equal(r.totals.falseAlarm, 3);
    assert.equal(r.totals.real, 1);
    const ids = r.suggestions.map((s) => s.id).sort();
    assert.deepEqual(ids, ["add_destination:a:partner.example", "add_tool:a:search", "narrow_wildcard:w:fetch_doc,search", "new_agent:ghost:fetch_doc"]);
    assert.ok(!ids.some((id) => id.includes("read_file")), "a real problem is never suggested as allowed");

    const next = applySuggestions(policy, r.suggestions, ids);
    assert.deepEqual(next.agents.a!.allowedTools, ["fetch_doc", "send_email", "search"]);
    assert.deepEqual(next.agents.a!.allowedDestinations, ["home.example", "partner.example"]);
    assert.deepEqual(next.agents.ghost!.allowedTools, ["fetch_doc"]);
    assert.deepEqual(next.agents.w!.allowedTools, ["fetch_doc", "search"]);
    assert.throws(() => applySuggestions(policy, r.suggestions, ["add_tool:a:read_file"]), /no longer applies/);
  });

  it("lets a later verdict replace an earlier one", async () => {
    const entries = await run();
    const seq = entries.find((e) => e.actionMetadata?.toolName === "search" && e.security?.watchOnly)!.seal.seq;
    const r = buildWatchReview([...entries, feedback(seq, "false_alarm"), feedback(seq, "real")], policy);
    assert.equal(r.items.find((i) => i.seq === seq)!.feedback!.label, "real");
    assert.ok(!r.suggestions.some((s) => s.kind === "add_tool"));
  });

  it("includes actions blocked under enforcement, but not refusals caused only by a freeze", async () => {
    const sink = memorySink();
    const guard = new WitnessGuard({ sink, tenantId: "t", tools, agents: policy.agents });
    await assert.rejects(guard.decide("a", "s", "search", {}), WitnessBlockedError);
    await guard.freeze("a", "manual");
    await assert.rejects(guard.decide("a", "s", "fetch_doc", {}), WitnessBlockedError);
    const r = buildWatchReview(sink.entries, policy);
    assert.equal(r.items.length, 1);
    assert.equal(r.items[0]!.mode, "enforce");
  });

  it("reports allowed tools that were never used", async () => {
    const sink = memorySink();
    const guard = new WitnessGuard({ sink, tenantId: "t", tools, agents: policy.agents });
    await guard.decide("a", "s", "fetch_doc", {});
    assert.deepEqual(buildWatchReview(sink.entries, policy).unused, [{ agentId: "a", tools: ["send_email"] }]);
  });
});

describe("Watch review over the API", () => {
  const policy: WitnessPolicyFile = { tenantId: "bank", mode: "watch", tools, agents: { a: { allowedTools: ["fetch_doc"] } } };
  const keys = { agent: "agent-key-0123456789", auditor: "auditor-key-0123456789", approver: "approver-key-0123456789", operator: "operator-key-0123456789" };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "review-"));
  const as = (k: string) => ({ Authorization: `Bearer ${k}`, "Content-Type": "application/json" });
  let server: WitnessServer;
  let base = "";

  before(async () => {
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: dir, policy,
      keys: [
        { role: "agent", key: keys.agent },
        { role: "auditor", key: keys.auditor, name: "internal-audit" },
        { role: "approver", key: keys.approver, name: "risk.desk@bank.example" },
        { role: "operator", key: keys.operator, name: "ai.platform@bank.example" },
      ],
    });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("seals a named review, suggests the change and applies it as a new policy version", async () => {
    const decided = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "a", sessionId: "s", tool: "search", args: {} }) });
    assert.equal(decided.status, 200, "watch-only lets it through");

    const review = await (await fetch(`${base}/api/watch/review`, { headers: as(keys.auditor) })).json();
    assert.equal(review.totals.unreviewed, 1);
    const seq = review.items[0].seq;

    // Auditors read; approvers review; only operators change policy; agents do none of it.
    assert.equal((await fetch(`${base}/api/watch/feedback`, { method: "POST", headers: as(keys.auditor), body: JSON.stringify({ seq, label: "false_alarm" }) })).status, 403);
    assert.equal((await fetch(`${base}/api/watch/review`, { headers: as(keys.agent) })).status, 403);
    assert.equal((await fetch(`${base}/api/watch/feedback`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ seq: 0, label: "false_alarm" }) })).status, 404, "only flagged entries can be reviewed");
    assert.equal((await fetch(`${base}/api/watch/feedback`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ seq, label: "maybe" }) })).status, 400);

    const fb = await fetch(`${base}/api/watch/feedback`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ seq, label: "false_alarm", note: "search is part of its job", by: "someone-else" }) });
    assert.equal(fb.status, 200);

    const after = await (await fetch(`${base}/api/watch/review`, { headers: as(keys.auditor) })).json();
    assert.equal(after.items[0].feedback.by, "risk.desk@bank.example", "a named key's name is sealed, not a typed one");
    assert.deepEqual(after.suggestions.map((s: { id: string }) => s.id), ["add_tool:a:search"]);

    assert.equal((await fetch(`${base}/api/watch/apply`, { method: "POST", headers: as(keys.approver), body: JSON.stringify({ ids: ["add_tool:a:search"], reason: "x" }) })).status, 403);
    assert.equal((await fetch(`${base}/api/watch/apply`, { method: "POST", headers: as(keys.operator), body: JSON.stringify({ ids: ["add_tool:a:nothing"], reason: "x" }) })).status, 409);
    const applied = await fetch(`${base}/api/watch/apply`, { method: "POST", headers: as(keys.operator), body: JSON.stringify({ ids: ["add_tool:a:search"], reason: "Tuned from watch review" }) });
    assert.equal(applied.status, 200);
    const body = await applied.json();
    assert.deepEqual(body.policy.agents.a.allowedTools, ["fetch_doc", "search"]);

    const chain = (await (await fetch(`${base}/api/chain`, { headers: as(keys.auditor) })).json()).chain;
    assert.ok(chain.some((e: { operation: string }) => e.operation === "watch_feedback"));
    assert.ok(chain.some((e: { operation: string; summary: string }) => e.operation === "policy_changed" && /Tuned from watch review/.test(e.summary)));
    assert.equal((await verifyChain(chain)).ok, true, "reviews and the change keep the chain intact");
    const final = await (await fetch(`${base}/api/watch/review`, { headers: as(keys.auditor) })).json();
    assert.equal(final.suggestions.length, 0, "nothing left to suggest once applied");
  });
});
