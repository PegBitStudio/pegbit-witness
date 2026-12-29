import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { memorySink } from "./audit.ts";
import { approvedCommandProblem, commandApproved } from "./commands.ts";
import { WitnessGuard, type AgentPolicy } from "./guard.ts";
import { validatePolicy } from "./workspace.ts";

const LIST = ["git status", "df -h *", "ls -la logs", "tail -n 20 logs/*", "wc -l", "mkdir -p *", "echo 'done now' >> logs/activity.log", "cat *", "grep -c * shared/*.txt"];
const yes = (c: string) => assert.equal(commandApproved(c, LIST), true, c);
const no = (c: string) => assert.equal(commandApproved(c, LIST), false, c);

describe("Approved commands", () => {
  it("lets listed commands through, joined or quoted", () => {
    ["git status", "  git   status ", "df -h .", "tail -n 20 logs/activity.log", "ls -la logs && df -h .", "ls -la logs | wc -l", "ls -la logs;", "mkdir -p 'my folder'", "echo 'done now' >> logs/activity.log", 'grep -c "oak board" shared/price-list.txt', 'g"i"t status'].forEach(yes);
  });
  it("refuses everything else", () => {
    ["", "git", "git push", "git status --short", "rm -rf finance", "tail -n 20 .env", "tail -n 20 logs/../.env", "tail -n 20 logs/a/b", "tail -n 200 logs/a.log", "cat /etc/passwd", "cat ../x", "cat -- x", "cat ~/x", "cat C:/x", "GIT status"].forEach(no);
  });
  it("refuses anything a shell would read differently", () => {
    ["git status; rm -rf x", "git status && rm x", "git status | sh", "git status & rm x", "git status &", "git status\nrm -rf x", "git status\r\nrm x", "df -h $(rm x)", "df -h `rm x`", 'df -h "$(rm x)"', "df -h $HOME", "cat .e*", "cat .en?", "cat {a,b}", "cat x > y", "cat < y", "cat x # y", "cat a\\ b", "cat 'open", "git status |& sh", "X=1 git status", "git status ||", "| git status", "cat \u00a0x", "cat x\0y", "(git status)", "echo 'done now' >> logs/other.log"].forEach(no);
  });
  it("does not accept lists that would allow anything", () => {
    for (const p of ["sh *", "/bin/bash -c *", "python3 *", "node *", "*", "* status", "sudo *", "xargs *", "", 5]) assert.ok(approvedCommandProblem(p), String(p));
    for (const p of ["git *", "node build.js", "sh tidy.sh"]) assert.equal(approvedCommandProblem(p), undefined, p);
    const policy = (allowedCommands: unknown) => ({ tenantId: "t", tools: {}, agents: { a: { allowedTools: [], allowedCommands } } });
    assert.deepEqual(validatePolicy(policy(["git *"])), []);
    assert.equal(validatePolicy(policy(["sh *"])).length, 1);
    assert.equal(validatePolicy(policy("git")).length, 1);
  });
  it("is quick on awkward input", () => {
    const t = performance.now();
    commandApproved("a".repeat(9000), ["*a".repeat(50)]); commandApproved("cat " + "a ".repeat(4000), LIST); commandApproved("x".repeat(5_000_000), LIST);
    assert.ok(performance.now() - t < 500);
  });
});

const make = (agent: Partial<AgentPolicy>, approver?: () => Promise<{ approved: boolean; approverId: string }>) => new WitnessGuard({
  sink: memorySink(), tenantId: "t",
  tools: { run: { capabilities: ["execute"], commandArg: "command" }, customer: { capabilities: ["read"], personalData: true, subjectArg: "id", outputTrusted: true }, send: { capabilities: ["external_send"], destinationArg: "to", outputTrusted: true } },
  agents: { a: { allowedTools: ["*"], allowedDestinations: ["shop.example"], ...agent } }, ...(approver ? { approver } : {}),
});

describe("Approved commands in a decision", () => {
  const decide = (args: unknown, allowedCommands?: string[]) => make({ allowedCommands }).evaluate("a", "s", "run", args);
  it("holds what is not listed, and changes nothing without a list", () => {
    assert.equal(decide({ command: "git status" }, LIST).decision, "allow");
    assert.equal(decide({ command: "cp -r finance public/" }, LIST).decision, "review");
    assert.equal(decide({ command: "git status" }, []).decision, "review");
    assert.equal(decide({ command: "cp -r finance public/" }).decision, "allow");
    for (const args of [{ command: ["sh", "-c", "x"] }, {}, null]) assert.equal(decide(args, LIST).decision, "review");
  });
  it("does not let a listed command past the other rules", () => {
    for (const c of ["cat .env", "cat .witness/evidence.jsonl"]) assert.equal(decide({ command: c }, LIST).decision, "block", c);
  });
});

describe("Calls made at the same moment", () => {
  const all = (g: WitnessGuard, tool: string, args: (i: number) => unknown) => Promise.all(Array.from({ length: 12 }, (_, i) => g.decide("a", "s", tool, args(i)).then(() => true, () => false)));
  it("count towards the personal-data limits", async () => {
    const job = { purpose: "help", multiplePeople: true };
    for (const personalData of [{ ...job, maxRecordsPerSession: 5 }, { ...job, maxRecordsPerDay: 5 }]) assert.equal((await all(make({ personalData }), "customer", (i) => ({ id: `C${i}` }))).filter(Boolean).length, 5);
  });
  it("count towards the daily sending limit, and refused ones do not", async () => {
    assert.equal((await all(make({ maxOutboundPerDay: 4 }), "send", () => ({ to: "x@shop.example" }))).filter(Boolean).length, 4);
    const g = make({ maxOutboundPerDay: 4 }, async () => ({ approved: false, approverId: "maria" }));
    assert.equal((await all(g, "send", () => ({ to: "x@evil.example" }))).filter(Boolean).length, 0);
    assert.equal(g.evaluate("a", "s2", "send", { to: "x@shop.example" }).findings.some((f) => f.rule === "limits.daily_outbound"), false);
  });
});
