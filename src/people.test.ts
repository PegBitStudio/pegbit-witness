// People: invitations, set-your-own-password links, resets, roles and removal; and the mail sender.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { WitnessServer } from "./server.ts";
import { totpCode } from "./identity.ts";
import { sendMail, mailConfigProblem, type MailMessage } from "./mail.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-people-"));
const usersFile = path.join(root, "users.json");
const ADMIN = "admin-key-0123456789abcdef";
const OP_ACME = "operator-acme-0123456789";
const AUD_ACME = "auditor-acme-0123456789";
const OP_GLOBEX = "operator-globex-0123456789";
const sent: MailMessage[] = [];

const server = new WitnessServer({
  workspaces: [
    { id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "operator", key: OP_ACME, name: "acme-ops" }, { role: "auditor", key: AUD_ACME, name: "acme-audit" }] },
    { id: "globex", dataDir: path.join(root, "globex"), policy: { ...starter, tenantId: "globex" }, keys: [{ role: "operator", key: OP_GLOBEX, name: "globex-ops" }] },
  ],
  port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, usersFile, log: () => {}, trustProxy: true,
  dashboardUrl: "https://witness.example/console/",
  mailSender: async (m) => { if (m.to.startsWith("fail")) throw new Error("550 mailbox unavailable"); sent.push(m); },
});
let base = "";
before(async () => { base = `http://127.0.0.1:${(await server.start()).port}`; });
after(async () => { await server.stop(); });

type Res = { status: number; body: any; cookie?: string };
// Each test "comes from" its own address, so the sign-in throttle of one test does not trip the next.
let address = "203.0.113.1";
const from = (n: number) => { address = `203.0.113.${n}`; };
const call = async (method: string, route: string, body?: unknown, auth?: { key?: string; cookie?: string }): Promise<Res> => {
  const r = await fetch(base + route, {
    method,
    headers: { "Content-Type": "application/json", "X-Forwarded-For": address, ...(auth?.key ? { Authorization: `Bearer ${auth.key}` } : {}), ...(auth?.cookie ? { Cookie: auth.cookie } : {}) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const cookie = r.headers.get("set-cookie")?.split(";")[0];
  return { status: r.status, body: await r.json().catch(() => ({})), ...(cookie ? { cookie } : {}) };
};
const tokenOf = (link: string) => link.split("#invite=")[1]!;
const stored = () => JSON.parse(fs.readFileSync(usersFile, "utf-8")).users as any[];
const code = (secret: string) => totpCode(secret, Math.floor(Date.now() / 30_000));

/** Accept a link with a password, then finish the authenticator step. Returns the session cookie. */
const acceptAndSignIn = async (token: string, password: string) => {
  const accepted = await call("POST", "/api/invite/accept", { token, password });
  assert.equal(accepted.status, 200, JSON.stringify(accepted.body));
  assert.equal(accepted.body.mfa, "setup");
  const done = await call("POST", "/api/session", { pending: accepted.body.pending, code: code(accepted.body.secret) });
  assert.equal(done.status, 200, JSON.stringify(done.body));
  return { cookie: done.cookie!, secret: accepted.body.secret as string };
};

describe("inviting a person", () => {
  let link = "";

  it("an administrator invites by email and gets a one-time link; the link is also emailed", async () => {
    const r = await call("POST", "/api/people/invite", { email: "Ada@Example.org", name: "Ada", roles: { acme: "auditor" } }, { key: ADMIN });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    link = r.body.link;
    assert.match(link, /^https:\/\/witness\.example\/console\/#invite=[A-Za-z0-9_-]{40,}$/);
    assert.equal(r.body.emailed, true);
    assert.equal(r.body.person.status, "invited");
    assert.equal(sent.at(-1)!.to, "ada@example.org");
    assert.ok(sent.at(-1)!.text.includes(link));
  });

  it("the accounts file never holds a usable link or a password", () => {
    const raw = fs.readFileSync(usersFile, "utf-8");
    assert.ok(!raw.includes(tokenOf(link)));
    const u = stored().find((x) => x.email === "ada@example.org");
    assert.equal(u.passwordHash, "");
    assert.match(u.invite.tokenHash, /^[0-9a-f]{64}$/);
  });

  it("the invited person cannot sign in before choosing a password", async () => {
    const r = await call("POST", "/api/session", { email: "ada@example.org", password: "" });
    assert.equal(r.status, 401);
  });

  it("the link shows who it is for, refuses a weak password, then works once", async () => {
    const check = await call("POST", "/api/invite/check", { token: tokenOf(link) });
    assert.equal(check.status, 200);
    assert.equal(check.body.email, "ada@example.org");
    assert.equal(check.body.kind, "invite");
    assert.equal((await call("POST", "/api/invite/accept", { token: tokenOf(link), password: "short" })).status, 400);
    const { cookie } = await acceptAndSignIn(tokenOf(link), "a long passphrase for ada");
    const ws = await call("GET", "/api/workspaces", undefined, { cookie });
    assert.equal(ws.status, 200);
    assert.deepEqual(ws.body.workspaces.map((w: any) => [w.id, w.role]), [["acme", "auditor"]]);
    // Used: the same link is dead.
    assert.equal((await call("POST", "/api/invite/check", { token: tokenOf(link) })).status, 404);
    assert.equal((await call("POST", "/api/invite/accept", { token: tokenOf(link), password: "another long passphrase" })).status, 404);
  });

  it("the invitation and the acceptance are sealed in the workspace's evidence, without the link", async () => {
    const chain = await call("GET", "/api/chain?workspace=acme", undefined, { key: ADMIN });
    const changes = chain.body.chain.filter((e: any) => e.operation === "access_changed").map((e: any) => e.summary as string);
    assert.ok(changes.some((s: string) => /invited ada@example\.org as auditor in acme/.test(s)), changes.join(" | "));
    assert.ok(changes.some((s: string) => /ada@example\.org accepted their invitation/.test(s)));
    assert.ok(!JSON.stringify(chain.body).includes(tokenOf(link)));
  });

  it("refuses a bad email, an unknown workspace and an empty role list", async () => {
    assert.equal((await call("POST", "/api/people/invite", { email: "not-an-email", roles: { acme: "auditor" } }, { key: ADMIN })).status, 400);
    assert.equal((await call("POST", "/api/people/invite", { email: "x@example.org", roles: { nowhere: "auditor" } }, { key: ADMIN })).status, 400);
    assert.equal((await call("POST", "/api/people/invite", { email: "x@example.org", roles: {} }, { key: ADMIN })).status, 400);
  });
});

describe("who may manage people", () => {
  before(() => from(2));
  it("an auditor cannot, and nobody can without signing in", async () => {
    assert.equal((await call("GET", "/api/people", undefined, { key: AUD_ACME })).status, 403);
    assert.equal((await call("GET", "/api/people")).status, 401);
    assert.equal((await call("POST", "/api/people/invite", { email: "x@example.org", roles: { acme: "auditor" } }, { key: AUD_ACME })).status, 403);
  });

  it("a workspace operator manages only their own workspace and cannot make administrators", async () => {
    const ok = await call("POST", "/api/people/invite", { email: "bo@example.org", roles: { acme: "approver" } }, { key: OP_ACME });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal((await call("POST", "/api/people/invite", { email: "c@example.org", roles: { globex: "auditor" } }, { key: OP_ACME })).status, 403);
    assert.equal((await call("POST", "/api/people/invite", { email: "c@example.org", roles: { "*": "admin" } }, { key: OP_ACME })).status, 403);
    assert.equal((await call("POST", "/api/people/invite", { email: "c@example.org", roles: { "*": "auditor" } }, { key: OP_ACME })).status, 403);
  });

  it("an operator sees only their workspace's people and roles", async () => {
    await call("POST", "/api/people/invite", { email: "gil@example.org", roles: { globex: "auditor" } }, { key: ADMIN });
    await call("POST", "/api/people/invite", { email: "bo@example.org", roles: { globex: "auditor" } }, { key: ADMIN });
    const list = await call("GET", "/api/people", undefined, { key: OP_ACME });
    const emails = list.body.people.map((p: any) => p.email);
    assert.ok(emails.includes("bo@example.org") && emails.includes("ada@example.org"));
    assert.ok(!emails.includes("gil@example.org"));
    const bo = list.body.people.find((p: any) => p.email === "bo@example.org");
    assert.deepEqual(bo.roles, { acme: "approver" });
    assert.equal(bo.canManage, false);
    assert.equal(list.body.canGrantAdmin, false);
  });

  it("an operator cannot take over an account that also has roles elsewhere", async () => {
    // bo is in acme and globex: a link made by acme's operator would open globex too.
    assert.equal((await call("POST", "/api/people/reset", { email: "bo@example.org" }, { key: OP_ACME })).status, 403);
    assert.equal((await call("POST", "/api/people/disable", { email: "bo@example.org" }, { key: OP_ACME })).status, 403);
    // Re-inviting a pending shared account adds the role but hands out no link.
    const again = await call("POST", "/api/people/invite", { email: "bo@example.org", roles: { acme: "auditor" } }, { key: OP_ACME });
    assert.equal(again.status, 200);
    assert.equal(again.body.link, undefined);
    assert.equal(again.body.alreadyHasAccount, true);
  });

  it("removing as an operator takes away only that workspace; the administrator removes the account", async () => {
    const r = await call("POST", "/api/people/remove", { email: "bo@example.org" }, { key: OP_ACME });
    assert.equal(r.status, 200);
    assert.equal(r.body.removed, false);
    assert.deepEqual(stored().find((x) => x.email === "bo@example.org").roles, { globex: "auditor" });
    const gone = await call("POST", "/api/people/remove", { email: "bo@example.org" }, { key: ADMIN });
    assert.equal(gone.body.removed, true);
    assert.equal(stored().find((x) => x.email === "bo@example.org"), undefined);
  });
});

describe("an administrator who is a person", () => {
  before(() => from(3));
  let cookie = "";
  let secret = "";

  it("is invited, signs in, and can open People", async () => {
    const inv = await call("POST", "/api/people/invite", { email: "root@example.org", roles: { "*": "admin" } }, { key: ADMIN });
    ({ cookie, secret } = await acceptAndSignIn(tokenOf(inv.body.link), "the administrator passphrase"));
    const session = await call("GET", "/api/session", undefined, { cookie });
    assert.equal(session.body.managesPeople, true);
    assert.equal(session.body.person.email, "root@example.org");
    const list = await call("GET", "/api/people", undefined, { cookie });
    assert.equal(list.status, 200);
    assert.equal(list.body.canGrantAdmin, true);
    assert.equal(list.body.you, "root@example.org");
    assert.ok(list.body.people.find((p: any) => p.email === "root@example.org").lastSignInAt);
  });

  it("cannot remove, switch off or demote themselves", async () => {
    assert.equal((await call("POST", "/api/people/remove", { email: "root@example.org" }, { cookie })).status, 400);
    assert.equal((await call("POST", "/api/people/disable", { email: "root@example.org" }, { cookie })).status, 400);
    assert.equal((await call("POST", "/api/people/roles", { email: "root@example.org", roles: { acme: "auditor" } }, { cookie })).status, 400);
  });

  it("changes a role, and the person's open session ends so the new role applies", async () => {
    const inv = await call("POST", "/api/people/invite", { email: "dee@example.org", roles: { acme: "auditor" } }, { cookie });
    const dee = await acceptAndSignIn(tokenOf(inv.body.link), "dee has a long passphrase");
    assert.equal((await call("GET", "/api/workspaces", undefined, { cookie: dee.cookie })).status, 200);
    const changed = await call("POST", "/api/people/roles", { email: "dee@example.org", roles: { acme: "operator" } }, { cookie });
    assert.equal(changed.status, 200);
    assert.deepEqual(changed.body.person.roles, { acme: "operator" });
    assert.equal((await call("GET", "/api/workspaces", undefined, { cookie: dee.cookie })).status, 401);
  });

  it("switching an account off stops sign-in; switching it on restores it", async () => {
    assert.equal((await call("POST", "/api/people/disable", { email: "dee@example.org" }, { cookie })).status, 200);
    assert.equal((await call("POST", "/api/session", { email: "dee@example.org", password: "dee has a long passphrase" })).status, 401);
    assert.equal((await call("POST", "/api/people/reset", { email: "dee@example.org" }, { cookie })).status, 400);
    assert.equal((await call("POST", "/api/people/enable", { email: "dee@example.org" }, { cookie })).status, 200);
    assert.equal((await call("POST", "/api/session", { email: "dee@example.org", password: "dee has a long passphrase" })).status, 200);
  });

  it("a reset link replaces the password, part of a fresh address", () => from(4));
  it("a reset link replaces the password and sets the authenticator app up again", async () => {
    const reset = await call("POST", "/api/people/reset", { email: "dee@example.org" }, { cookie });
    assert.equal(reset.status, 200);
    assert.equal(reset.body.kind, "reset");
    // The old password still works until the link is used.
    assert.equal((await call("POST", "/api/session", { email: "dee@example.org", password: "dee has a long passphrase" })).status, 200);
    const fresh = await acceptAndSignIn(tokenOf(reset.body.link), "a brand new passphrase for dee");
    assert.ok(fresh.cookie);
    assert.equal((await call("POST", "/api/session", { email: "dee@example.org", password: "dee has a long passphrase" })).status, 401);
    const again = await call("POST", "/api/session", { email: "dee@example.org", password: "a brand new passphrase for dee" });
    assert.equal(again.body.mfa, "code");
  });

  it("keeps the administrator's own authenticator secret out of every response", async () => {
    const list = await call("GET", "/api/people", undefined, { cookie });
    assert.ok(!JSON.stringify(list.body).includes(secret));
    assert.ok(!JSON.stringify(list.body).includes("passwordHash"));
  });
});

describe("forgot my password", () => {
  before(() => from(5));
  it("emails a reset link to a real account and says the same thing for an unknown one", async () => {
    const before = sent.length;
    const real = await call("POST", "/api/password/forgot", { email: "ada@example.org" });
    const unknown = await call("POST", "/api/password/forgot", { email: "nobody@example.org" });
    assert.deepEqual(real.body, unknown.body);
    assert.equal(real.status, 200);
    assert.equal(sent.length, before + 1);
    assert.equal(sent.at(-1)!.to, "ada@example.org");
    const link = /https:\/\/witness\.example\/console\/#invite=[A-Za-z0-9_-]+/.exec(sent.at(-1)!.text)![0];
    const check = await call("POST", "/api/invite/check", { token: tokenOf(link) });
    assert.equal(check.body.kind, "reset");
  });

  it("stops after three requests an hour for one account", async () => {
    const before = sent.length;
    for (let i = 0; i < 4; i++) await call("POST", "/api/password/forgot", { email: "ada@example.org" });
    assert.equal(sent.length, before + 2); // one was sent in the test above
  });
});

describe("sending email", () => {
  it("speaks SMTP: signs in, sends one message, protects lines that start with a dot", async () => {
    const lines: string[] = [];
    let data = "";
    const smtp = net.createServer((sock) => {
      let inData = false;
      let buf = "";
      sock.on("error", () => {});
      sock.write("220 test ready\r\n");
      sock.on("data", (c) => {
        buf += c.toString();
        if (inData) {
          if (buf.endsWith("\r\n.\r\n")) { data = buf; buf = ""; inData = false; sock.write("250 queued\r\n"); }
          return;
        }
        let i;
        while ((i = buf.indexOf("\r\n")) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          lines.push(line);
          if (line.startsWith("EHLO")) sock.write("250-test\r\n250 AUTH PLAIN\r\n");
          else if (line.startsWith("AUTH PLAIN")) sock.write("235 ok\r\n");
          else if (line === "DATA") { inData = true; sock.write("354 go\r\n"); }
          else if (line === "QUIT") { sock.write("221 bye\r\n"); sock.end(); }
          else sock.write("250 ok\r\n");
        }
      });
    });
    await new Promise<void>((r) => smtp.listen(0, "127.0.0.1", r));
    const port = (smtp.address() as net.AddressInfo).port;
    try {
      await sendMail({ url: `smtp://user%40example.org:p%40ss@127.0.0.1:${port}`, from: "PegBit Witness <witness@example.org>", timeoutMs: 4000 },
        { to: "ada@example.org", subject: "Hello\r\nBcc: evil@example.org", text: "Line one\n.hidden\nEnd" });
    } finally {
      await new Promise<void>((r) => smtp.close(() => r()));
    }
    const authLine = lines.find((l) => l.startsWith("AUTH PLAIN "))!;
    assert.equal(Buffer.from(authLine.slice(11), "base64").toString(), "\u0000user@example.org\u0000p@ss");
    assert.ok(lines.includes("MAIL FROM:<witness@example.org>"));
    assert.ok(lines.includes("RCPT TO:<ada@example.org>"));
    assert.match(data, /^Subject: Hello Bcc: evil@example\.org\r\n/m);
    assert.doesNotMatch(data, /^Bcc:/m);
    assert.ok(data.includes("\r\n..hidden\r\n"));
  });

  it("refuses to send a link in the clear to a server on the network", async () => {
    await assert.rejects(sendMail({ url: "smtp://198.51.100.1:1", from: "w@example.org", timeoutMs: 800 }, { to: "a@example.org", subject: "x", text: "y" }));
  });

  it("explains bad settings without printing the password", () => {
    assert.match(mailConfigProblem({ url: "http://user:secret@host", from: "w@example.org" })!, /smtps:\/\/ or smtp:\/\//);
    assert.match(mailConfigProblem({ url: "smtps://user:secret@host", from: "nobody" })!, /MAIL_FROM/);
    assert.equal(mailConfigProblem({ url: "smtps://user:secret@smtp.example.org:465", from: "Witness <w@example.org>" }), null);
  });
});

describe("automatic emails and the test email", () => {
  before(() => from(6));

  it("says why an invitation email did not go, and still gives the link", async () => {
    const r = await call("POST", "/api/people/invite", { email: "fail.person@example.org", roles: { acme: "auditor" } }, { key: ADMIN });
    assert.equal(r.status, 200);
    assert.equal(r.body.emailed, false);
    assert.match(r.body.emailError, /550 mailbox unavailable/);
    assert.match(r.body.link, /#invite=/);
  });

  it("marks emailed invitations in the evidence, never the link", async () => {
    const r = await call("POST", "/api/people/invite", { email: "kim@example.org", roles: { acme: "auditor" } }, { key: ADMIN });
    assert.equal(r.body.emailed, true);
    assert.equal(r.body.emailError, undefined);
    const chain = await call("GET", "/api/chain?workspace=acme", undefined, { key: ADMIN });
    const text = chain.body.chain.filter((e: any) => e.operation === "access_changed").map((e: any) => e.summary as string);
    assert.ok(text.some((t: string) => /invited kim@example\.org as auditor in acme \(link emailed\)/.test(t)));
    assert.ok(!JSON.stringify(chain.body).includes(tokenOf(r.body.link)));
  });

  it("sends a test email only to someone already on the list", async () => {
    const before = sent.length;
    const ok = await call("POST", "/api/people/test-email", { email: "kim@example.org" }, { key: ADMIN });
    assert.equal(ok.status, 200);
    assert.equal(sent.length, before + 1);
    assert.match(sent.at(-1)!.subject, /Test email/);
    const stranger = await call("POST", "/api/people/test-email", { email: "stranger@example.org" }, { key: ADMIN });
    assert.equal(stranger.status, 404);
    assert.equal(sent.length, before + 1);
  });

  it("explains a mail server refusal, and a workspace operator cannot mail someone outside their workspace", async () => {
    const refused = await call("POST", "/api/people/test-email", { email: "fail.person@example.org" }, { key: ADMIN });
    assert.equal(refused.status, 422);
    assert.match(refused.body.error, /550 mailbox unavailable/);
    await call("POST", "/api/people/invite", { email: "both@example.org", roles: { acme: "auditor", globex: "auditor" } }, { key: ADMIN });
    assert.equal((await call("POST", "/api/people/test-email", { email: "both@example.org" }, { key: OP_ACME })).status, 403);
  });

  it("limits test emails", async () => {
    let last = 0;
    for (let i = 0; i < 6; i++) last = (await call("POST", "/api/people/test-email", { email: "kim@example.org" }, { key: ADMIN })).status;
    assert.equal(last, 429);
  });
});

describe("two Witness servers on one address (staging beside live)", () => {
  it("signing in to one does not sign you out of the other", async () => {
    const mk = (id: string, tenant: string, dashboard: string) => new WitnessServer({
      workspaces: [{ id, dataDir: path.join(root, `two-${id}`), policy: { ...starter, tenantId: tenant }, keys: [{ role: "auditor", key: `${id}-auditor-key-0123456789` }] }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: `${id}-admin-key-0123456789`, log: () => {}, dashboardUrl: dashboard,
    });
    const live = mk("live", "acme", "https://witness.example:8445/console/");
    const staging = mk("staging", "acme", "https://witness.example:8448/console/");
    const a = `http://127.0.0.1:${(await live.start()).port}`;
    const b = `http://127.0.0.1:${(await staging.start()).port}`;
    try {
      // One browser: its cookies are shared between the two (same address, different ports).
      const jar = new Map<string, string>();
      const signIn = async (url: string, key: string) => {
        const r = await fetch(`${url}/api/session`, { method: "POST", headers: { "Content-Type": "application/json", Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") }, body: JSON.stringify({ apiKey: key }) });
        const m = /(witness_session[A-Za-z0-9_]*)=([^;]+)/.exec(r.headers.get("set-cookie") ?? "");
        assert.ok(m, "a session cookie is set");
        jar.set(m![1]!, m![2]!);
      };
      const status = async (url: string) => (await fetch(`${url}/api/workspaces`, { headers: { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } })).status;
      await signIn(a, "live-admin-key-0123456789");
      await signIn(b, "staging-admin-key-0123456789");
      assert.equal(await status(a), 200, "live is still signed in after signing in to staging");
      assert.equal(await status(b), 200);
      assert.equal(jar.size, 2, "each deployment has its own cookie name");
    } finally {
      await live.stop();
      await staging.stop();
    }
  });
});
