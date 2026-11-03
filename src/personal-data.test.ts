import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { memorySink } from "./audit.ts";
import { WitnessBlockedError, WitnessGuard, type GuardOptions } from "./guard.ts";
import { findPersonalData, personalFingerprint } from "./personal-data.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";

describe("Spotting personal data", () => {
  it("finds emails, phones, card, ID and bank numbers", () => {
    const kinds = findPersonalData("jane@example.com, +44 20 7946 0958, (212) 555-0182, 4111 1111 1111 1111, 123-45-6789, GB82 WEST 1234 5698 7654 32").map((m) => m.kind);
    assert.deepEqual(kinds.sort(), ["bank_account", "card", "email", "national_id", "phone", "phone"]);
  });

  it("leaves ordinary business text alone", () => {
    for (const text of ["Order 12345 on 2026-11-03", "invoice 2026-001, version 1.2.3, total 1500.00", "ref 1234567890123", "Meeting at 10:30 in room 4"]) {
      assert.deepEqual(findPersonalData(text), [], text);
    }
  });

  it("fingerprints the same value the same way however it is written, and differently per tenant", () => {
    assert.equal(personalFingerprint("t", "+44 20 7946 0958"), personalFingerprint("t", "+442079460958"));
    assert.equal(personalFingerprint("t", "Jane@Example.com"), personalFingerprint("t", "jane@example.com"));
    assert.notEqual(personalFingerprint("t", "jane@example.com"), personalFingerprint("other", "jane@example.com"));
  });
});

describe("Personal data in the guard", () => {
  const tools: GuardOptions["tools"] = {
    get_request: { capabilities: ["read"], personalData: true, subjectArg: "email" },
    send_email: { capabilities: ["external_send"], destinationArg: "to" },
    write_file: { capabilities: ["write"], pathArg: "path" },
    read_file: { capabilities: ["read"], pathArg: "path" },
    search: { capabilities: ["read"] },
  };
  const make = (agents: GuardOptions["agents"], extra: Partial<GuardOptions> = {}) => {
    const sink = memorySink();
    return { sink, guard: new WitnessGuard({ sink, tenantId: "t", tools, agents, personalDataLocations: ["/data/members"], ...extra }) };
  };
  const helper = { allowedTools: ["get_request", "send_email", "write_file", "read_file", "search"], allowedDestinations: ["example.com", "altar.example"],
    personalData: { purpose: "Reply to the person who sent a prayer request", maxRecordsPerSession: 3 } };

  it("refuses an agent with no personal-data job touching a personal-data store or place", async () => {
    const { guard } = make({ bot: { allowedTools: ["get_request", "read_file"] } });
    await assert.rejects(guard.decide("bot", "s", "get_request", { email: "jane@example.com" }), (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.no_purpose"));
    await assert.rejects(guard.decide("bot", "s2", "read_file", { path: "/data/members/list.csv" }), WitnessBlockedError);
  });

  it("asks a person when an agent with no job sends personal data, but lets it read", async () => {
    const { guard } = make({ bot: { allowedTools: ["send_email", "search"], allowedDestinations: ["example.com"] } });
    assert.equal((await guard.decide("bot", "s", "search", { q: "jane@example.com" })).decision, "allow");
    await assert.rejects(guard.decide("bot", "s", "send_email", { to: "team@example.com", body: "Call Jane on +44 20 7946 0958" }),
      (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.no_purpose"));
  });

  it("allows the job: reading one person's request and replying to that person", async () => {
    const { guard, sink } = make({ helper });
    assert.equal((await guard.decide("helper", "s", "get_request", { email: "jane@example.com" })).decision, "allow");
    assert.equal((await guard.decide("helper", "s", "send_email", { to: "jane@example.com", body: "We are praying for you" })).decision, "allow");
    const pd = sink.entries[0]!.security!.personalData!;
    assert.equal(pd.store, true);
    assert.equal(pd.person, personalFingerprint("t", "jane@example.com"));
    assert.ok(!JSON.stringify(sink.entries).includes("jane@example.com"), "the evidence never holds the value itself");
  });

  it("asks a person before sending personal data to anyone else", async () => {
    const { guard } = make({ helper });
    await guard.decide("helper", "s", "get_request", { email: "jane@example.com" });
    await assert.rejects(guard.decide("helper", "s", "send_email", { to: "someone@altar.example", body: "Jane's request" }),
      (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.sent_out"));
  });

  it("asks a person before personal data is copied somewhere not meant for it", async () => {
    const { guard } = make({ helper });
    await guard.decide("helper", "s", "get_request", { email: "jane@example.com" });
    await assert.rejects(guard.decide("helper", "s", "write_file", { path: "/tmp/export.csv", content: "x" }),
      (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.copied_out"));
    assert.equal((await guard.decide("helper", "s", "write_file", { path: "/data/members/notes.txt", content: "x" })).decision, "allow", "writing back where it belongs is fine");
  });

  it("asks a person when a one-person session reaches a second person", async () => {
    const { guard } = make({ helper });
    await guard.decide("helper", "s", "get_request", { email: "jane@example.com" });
    await assert.rejects(guard.decide("helper", "s", "get_request", { email: "sam@example.com" }),
      (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.other_person"));
    const many = make({ helper: { ...helper, personalData: { ...helper.personalData, multiplePeople: true } } });
    await many.guard.decide("helper", "s", "get_request", { email: "jane@example.com" });
    assert.equal((await many.guard.decide("helper", "s", "get_request", { email: "sam@example.com" })).decision, "allow");
  });

  it("asks a person once a session goes over its volume limit, including data read in tool results", async () => {
    const { guard } = make({ helper: { ...helper, personalData: { ...helper.personalData, multiplePeople: true } } });
    const dump = "a@example.com b@example.com c@example.com d@example.com";
    const { record } = await guard.ingest(dump, { agentId: "helper", sessionId: "s", source: "tool_output", origin: "members_db", trusted: true });
    assert.ok(record.security!.findings.some((f) => f.rule === "personal_data.bulk"));
    await assert.rejects(guard.decide("helper", "s", "get_request", { email: "e@example.com" }),
      (e: WitnessBlockedError) => e.verdict.findings.some((f) => f.rule === "personal_data.bulk"));
  });

  it("in watch-only mode, records what it would have done and lets it through", async () => {
    const { guard, sink } = make({ bot: { allowedTools: ["get_request"] } }, { mode: "watch" });
    const v = await guard.decide("bot", "s", "get_request", { email: "jane@example.com" });
    assert.equal(v.watchOnly?.wouldHave, "block");
    assert.equal(sink.entries.at(-1)!.outcome, "flagged");
  });
});

describe("Who touched my data, over the API", () => {
  const policy: WitnessPolicyFile = {
    tenantId: "altar",
    tools: { get_request: { capabilities: ["read"], personalData: true, subjectArg: "email" }, search: { capabilities: ["read"] }, send_email: { capabilities: ["external_send"], destinationArg: "to" } },
    agents: { helper: { allowedTools: ["get_request", "search", "send_email"], allowedDestinations: ["example.com"], personalData: { purpose: "Reply to prayer requests" } } },
    personalDataLocations: ["/data/members"],
  };
  const keys = { agent: "agent-key-0123456789", auditor: "auditor-key-0123456789" };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pd-"));
  const as = (k: string) => ({ Authorization: `Bearer ${k}`, "Content-Type": "application/json" });
  let server: WitnessServer;
  let base = "";

  before(async () => {
    server = new WitnessServer({ port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: dir, policy,
      keys: [{ role: "agent", key: keys.agent }, { role: "auditor", key: keys.auditor, name: "dpo@altar.example" }] });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("finds every action touching one person, seals the search, and never stores the value", async () => {
    const decide = (args: unknown) => fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "helper", sessionId: "s", tool: "get_request", args }) });
    assert.equal((await decide({ email: "Jane@Example.com" })).status, 200);
    await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "helper", sessionId: "s", tool: "search", args: { q: "no personal data" } }) });
    const reply = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ agentId: "helper", sessionId: "s", tool: "send_email", args: { to: "jane@example.com", body: "Praying for you" } }) });
    assert.equal(reply.status, 200, "replying to the person served is the job");

    assert.equal((await fetch(`${base}/api/personal-data/lookup`, { method: "POST", headers: as(keys.agent), body: JSON.stringify({ value: "jane@example.com" }) })).status, 403, "agents cannot search");
    const r = await (await fetch(`${base}/api/personal-data/lookup`, { method: "POST", headers: as(keys.auditor), body: JSON.stringify({ value: " jane@example.com " }) })).json();
    assert.deepEqual(r.matches.map((m: { tool: string }) => m.tool), ["get_request", "send_email"]);
    assert.deepEqual(r.matches[0].kinds, ["email", "person"]);
    assert.deepEqual(r.matches[1].kinds, ["recipient"]);

    const chain = (await (await fetch(`${base}/api/chain`, { headers: as(keys.auditor) })).json()).chain;
    const lookup = chain.find((e: { operation: string }) => e.operation === "personal_data_lookup");
    assert.equal(lookup.subjectId, "dpo@altar.example");
    assert.ok(!JSON.stringify(chain).toLowerCase().includes("jane@example.com"), "neither the action nor the search stores the email");
  });
});
