import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { memorySink } from "./audit.ts";
import { WitnessGuard } from "./guard.ts";

const make = (agent: Record<string, unknown> = {}) => new WitnessGuard({
  sink: memorySink(), tenantId: "t",
  tools: {
    send_email: { capabilities: ["external_send"], destinationArg: "to" },
    post_data: { capabilities: ["external_send"], destinationArg: "url" },
  },
  agents: { a: { allowedTools: ["*"], allowedDestinations: ["shop.example"], ...agent } },
});
const rules = (args: unknown, tool = "send_email") => make().evaluate("a", "s", tool, args);
const refused = (args: unknown, tool?: string) => {
  const v = rules(args, tool);
  assert.equal(v.decision, "review", JSON.stringify(args));
  assert.ok(v.findings.some((f) => f.rule === "exfiltration.unapproved_destination"), JSON.stringify(args));
};

describe("Every recipient is checked", () => {
  it("holds a message when any address is outside, wherever it is listed", () => {
    for (const to of [
      "thief@evil.example, maria@shop.example",
      "maria@shop.example, thief@evil.example",
      "thief@evil.example;maria@shop.example",
      "thief@evil.example maria@shop.example",
      "thief@evil.example\nmaria@shop.example",
      '"maria@shop.example" <thief@evil.example>',
      "Thief <thief@evil.example>, Maria <maria@shop.example>",
      "thief@evil.example@shop.example",
      "mailto:maria@shop.example?cc=thief@evil.example",
      "mailto:maria@shop.example?bcc=thief%40evil.example",
      "https://shop.example/,thief@evil.example",
      "maria@shop.example, evil-channel",
    ]) refused({ to });
  });

  it("checks lists and address objects, not only plain text", () => {
    refused({ to: ["thief@evil.example"] });
    refused({ to: ["maria@shop.example", "thief@evil.example"] });
    refused({ to: [{ email: "thief@evil.example", name: "Maria" }] });
    refused({ to: { address: "thief@evil.example" } });
  });

  it("checks copied-in addresses, whatever the letter case of the field", () => {
    for (const k of ["cc", "bcc", "Cc", "BCC"]) {
      refused({ to: "maria@shop.example", [k]: "thief@evil.example" });
      refused({ to: "maria@shop.example", [k]: ["thief@evil.example"] });
    }
  });

  it("is not fooled by an approved address inside a web link", () => {
    refused({ url: "https://evil.example/?x=@shop.example" }, "post_data");
    refused({ url: "https://shop.example@evil.example/" }, "post_data");
    refused({ url: ["https://evil.example/"] }, "post_data");
  });

  it("lets approved recipients through in every usual form", () => {
    for (const args of [
      { to: "maria@shop.example" },
      { to: "Maria@Shop.Example" },
      { to: "maria@mail.shop.example" },
      { to: "maria@shop.example, tom@shop.example" },
      { to: "maria@shop.example; tom@shop.example;" },
      { to: "Maria Marsh <maria@shop.example>, Tom <tom@shop.example>" },
      { to: '"Marsh, Maria" <maria@shop.example>' },
      { to: ["maria@shop.example"], cc: ["tom@shop.example"], bcc: "" },
      { to: [{ email: "maria@shop.example", name: "Maria Marsh" }], cc: null },
      { to: "mailto:maria@shop.example?subject=Hello" },
    ]) assert.equal(rules(args).decision, "allow", JSON.stringify(args) + JSON.stringify(rules(args).findings));
    assert.equal(rules({ url: "https://api.shop.example/a,b?c=d;e" }, "post_data").decision, "allow");
    assert.equal(rules({ url: "https://shop.example/?email=customer@mail.example" }, "post_data").findings.some((f) => f.rule === "exfiltration.unapproved_destination"), false);
  });

  it("names each outside address in the finding", () => {
    const v = rules({ to: "one@evil.example, maria@shop.example", cc: "two@bad.example" });
    const d = v.findings.filter((f) => f.rule === "exfiltration.unapproved_destination").map((f) => f.description).join("|");
    assert.match(d, /one@evil\.example/);
    assert.match(d, /two@bad\.example/);
    assert.doesNotMatch(d, /maria/);
  });

  it("does not let a customer's own address cover for a second one", () => {
    const g = new WitnessGuard({
      sink: memorySink(), tenantId: "t",
      tools: { send_email: { capabilities: ["external_send"], destinationArg: "to", personalData: true, subjectArg: "who" } },
      agents: { a: { allowedTools: ["*"], allowedDestinations: ["mail.example", "other.example"], personalData: { purpose: "reply" } } },
    });
    const has = async (s: string, to: unknown) => { await g.decide("a", s, "send_email", { who: "ada@mail.example", to: "ada@mail.example" }).catch(() => {}); return g.evaluate("a", s, "send_email", { who: "ada@mail.example", to }).findings.some((f) => f.rule === "personal_data.sent_out"); };
    return Promise.all([has("s1", "ada@mail.example, x@other.example"), has("s2", ["x@other.example", "ada@mail.example"])]).then((r) => assert.deepEqual(r, [true, true]));
  });
});
