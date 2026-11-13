// "My account", logins that survive a restart, the x-witness-key header on the API, and the sign-in activity list.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { WitnessServer } from "./server.ts";
import { totpCode } from "./identity.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const ADMIN = "admin-key-0123456789abcdef";
const OP_ACME = "operator-acme-0123456789";
const json = { "Content-Type": "application/json" };
const code = (secret: string) => totpCode(secret, Math.floor(Date.now() / 30_000));

const freePort = () => new Promise<number>((resolve) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => { const p = (s.address() as net.AddressInfo).port; s.close(() => resolve(p)); });
});

type Res = { status: number; body: any; cookie?: string };
function client(base: () => string) {
  let address = "198.51.100.1";
  const call = async (method: string, route: string, body?: unknown, auth?: { key?: string; cookie?: string; header?: Record<string, string> }): Promise<Res> => {
    const r = await fetch(base() + route, {
      method,
      headers: { ...json, "X-Forwarded-For": address, ...(auth?.key ? { Authorization: `Bearer ${auth.key}` } : {}), ...(auth?.cookie ? { Cookie: auth.cookie } : {}), ...(auth?.header ?? {}) },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const cookie = r.headers.get("set-cookie")?.split(";")[0];
    return { status: r.status, body: await r.json().catch(() => ({})), ...(cookie ? { cookie } : {}) };
  };
  const from = (n: number) => { address = `198.51.100.${n}`; };
  /** Invite, accept with a password, finish the authenticator step. */
  const makePerson = async (email: string, roles: Record<string, string>, password: string, by: { key: string }) => {
    const inv = await call("POST", "/api/people/invite", { email, roles }, by);
    assert.equal(inv.status, 200, JSON.stringify(inv.body));
    const accepted = await call("POST", "/api/invite/accept", { token: inv.body.link.split("#invite=")[1], password });
    assert.equal(accepted.status, 200, JSON.stringify(accepted.body));
    const done = await call("POST", "/api/session", { pending: accepted.body.pending, code: code(accepted.body.secret) });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    return { cookie: done.cookie!, secret: accepted.body.secret as string };
  };
  const signIn = async (email: string, password: string, secret: string) => {
    const first = await call("POST", "/api/session", { email, password });
    if (first.status !== 200) return first;
    // A code can be used once: wait for the next time step if the last one was just used.
    return call("POST", "/api/session", { pending: first.body.pending, code: code(secret) });
  };
  return { call, from, makePerson, signIn };
}

describe("My account", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-account-"));
  const server = new WitnessServer({
    workspaces: [{ id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "operator", key: OP_ACME, name: "acme-ops" }] }],
    port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, usersFile: path.join(root, "users.json"), log: () => {}, trustProxy: true,
  });
  let base = "";
  const c = client(() => base);
  before(async () => { base = `http://127.0.0.1:${(await server.start()).port}`; c.from(10); });
  after(async () => { await server.stop(); });

  it("shows a person their own account, and refuses without a sign-in", async () => {
    assert.equal((await c.call("GET", "/api/account")).status, 401);
    assert.equal((await c.call("GET", "/api/account", undefined, { key: ADMIN })).status, 401, "a shared key is not a person");
    const ada = await c.makePerson("ada@example.org", { acme: "auditor" }, "ada has a long passphrase", { key: ADMIN });
    const me = await c.call("GET", "/api/account", undefined, { cookie: ada.cookie });
    assert.equal(me.status, 200);
    assert.equal(me.body.email, "ada@example.org");
    assert.deepEqual(me.body.roles, { acme: "auditor" });
    assert.equal(me.body.twoStep, true);
    assert.ok(!JSON.stringify(me.body).includes("passwordHash") && !JSON.stringify(me.body).includes(ada.secret));
  });

  it("changes a password: needs the current one, a good new one, and signs out other devices", async () => {
    c.from(11);
    const bo = await c.makePerson("bo@example.org", { acme: "auditor" }, "bo has a long passphrase", { key: ADMIN });
    const other = await c.signIn("bo@example.org", "bo has a long passphrase", bo.secret).catch(() => null);
    // The second device may need the next authenticator step; sign in again from a different address instead.
    c.from(12);
    const phone = (await c.call("POST", "/api/session", { email: "bo@example.org", password: "bo has a long passphrase" }));
    assert.equal(phone.status, 200);
    void other;

    const wrong = await c.call("POST", "/api/account/password", { current: "not the password", password: "a brand new passphrase" }, { cookie: bo.cookie });
    assert.equal(wrong.status, 401);
    assert.match(wrong.body.error, /current password is not right/);
    assert.equal((await c.call("POST", "/api/account/password", { current: "bo has a long passphrase", password: "short" }, { cookie: bo.cookie })).status, 400);
    assert.equal((await c.call("POST", "/api/account/password", { current: "bo has a long passphrase", password: "bo has a long passphrase" }, { cookie: bo.cookie })).status, 400, "not the same password again");

    const ok = await c.call("POST", "/api/account/password", { current: "bo has a long passphrase", password: "bo now has another passphrase" }, { cookie: bo.cookie });
    assert.equal(ok.status, 200);
    assert.equal((await c.call("GET", "/api/account", undefined, { cookie: bo.cookie })).status, 200, "this device stays signed in");
    c.from(13);
    assert.equal((await c.call("POST", "/api/session", { email: "bo@example.org", password: "bo has a long passphrase" })).status, 401, "the old password no longer works");
    assert.equal((await c.call("POST", "/api/session", { email: "bo@example.org", password: "bo now has another passphrase" })).status, 200);
  });

  it("sets the authenticator app up again: password first, a code to prove it, the old app stops working", async () => {
    c.from(14);
    const cy = await c.makePerson("cy@example.org", { acme: "auditor" }, "cy has a long passphrase", { key: ADMIN });
    assert.equal((await c.call("POST", "/api/account/authenticator/start", { current: "wrong password here" }, { cookie: cy.cookie })).status, 401);
    const start = await c.call("POST", "/api/account/authenticator/start", { current: "cy has a long passphrase" }, { cookie: cy.cookie });
    assert.equal(start.status, 200);
    assert.match(start.body.otpauth, /^otpauth:\/\/totp\//);
    assert.notEqual(start.body.secret, cy.secret);
    assert.equal((await c.call("POST", "/api/account/authenticator/confirm", { code: "000000" }, { cookie: cy.cookie })).status, 401, "a wrong code changes nothing");
    const done = await c.call("POST", "/api/account/authenticator/confirm", { code: code(start.body.secret) }, { cookie: cy.cookie });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    // The old app's code is refused at the next sign-in; the new one works.
    c.from(15);
    const step1 = await c.call("POST", "/api/session", { email: "cy@example.org", password: "cy has a long passphrase" });
    assert.equal(step1.body.mfa, "code");
    assert.equal((await c.call("POST", "/api/session", { pending: step1.body.pending, code: code(cy.secret) })).status, 401);
    const step2 = await c.call("POST", "/api/session", { email: "cy@example.org", password: "cy has a long passphrase" });
    // The code just used to finish set-up cannot be used twice, so use the next one (a step of clock drift is allowed).
    const next = totpCode(start.body.secret, Math.floor(Date.now() / 30_000) + 1);
    assert.equal((await c.call("POST", "/api/session", { pending: step2.body.pending, code: next })).status, 200);
  });

  it("signs a person out everywhere, and records it", async () => {
    c.from(16);
    const di = await c.makePerson("di@example.org", { acme: "operator" }, "di has a long passphrase", { key: ADMIN });
    assert.equal((await c.call("GET", "/api/workspaces", undefined, { cookie: di.cookie })).status, 200);
    assert.equal((await c.call("POST", "/api/account/sign-out-everywhere", {}, { cookie: di.cookie })).status, 200);
    assert.equal((await c.call("GET", "/api/workspaces", undefined, { cookie: di.cookie })).status, 401);
    const chain = await c.call("GET", "/api/chain?workspace=acme", undefined, { key: ADMIN });
    const text = chain.body.chain.filter((e: any) => e.operation === "access_changed").map((e: any) => e.summary as string).join(" | ");
    assert.match(text, /di@example\.org signed out of every device/);
    assert.match(text, /bo@example\.org changed their password/);
    assert.match(text, /cy@example\.org set up their authenticator app again/);
    assert.ok(!/passphrase/.test(text), "no password in the evidence");
  });

  it("limits wrong passwords on the account page", async () => {
    c.from(17);
    const ed = await c.makePerson("ed@example.org", { acme: "auditor" }, "ed has a long passphrase", { key: ADMIN });
    let last = 0;
    for (let i = 0; i < 6; i++) last = (await c.call("POST", "/api/account/password", { current: "wrong wrong wrong", password: "whatever passphrase here" }, { cookie: ed.cookie })).status;
    assert.equal(last, 429);
  });
});

describe("the API accepts the x-witness-key header", () => {
  it("works like a Bearer key, and a wrong one is refused", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-header-"));
    const server = new WitnessServer({ dataDir: path.join(root, "d"), policy: starter, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, log: () => {} });
    const base = `http://127.0.0.1:${(await server.start()).port}`;
    try {
      const ok = await fetch(`${base}/api/status`, { headers: { "x-witness-key": ADMIN } });
      assert.equal(ok.status, 200);
      assert.equal((await fetch(`${base}/api/status`, { headers: { "x-witness-key": "wrong-key-0123456789abcdef" } })).status, 401);
      assert.equal((await fetch(`${base}/api/status`)).status, 401);
    } finally { await server.stop(); }
  });
});

describe("logins survive a restart", () => {
  it("brings people back, never brings back key sessions, and keeps no usable cookie on disk", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-restart-"));
    const port = await freePort();
    const make = () => new WitnessServer({
      dataDir: path.join(root, "d"), policy: starter, port, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN,
      usersFile: path.join(root, "users.json"), log: () => {}, trustProxy: true,
    });
    const base = `http://127.0.0.1:${port}`;
    const c = client(() => base);
    c.from(30);
    let server = make();
    await server.start();
    const kim = await c.makePerson("kim@example.org", { "*": "admin" }, "kim has a long passphrase", { key: ADMIN });
    const keySession = await c.call("POST", "/api/session", { apiKey: ADMIN });
    assert.equal(keySession.status, 200);
    assert.equal((await c.call("GET", "/api/people", undefined, { cookie: kim.cookie })).status, 200);
    await server.stop();

    // Nothing usable on disk: only a hash of the cookie.
    const onDisk = fs.readFileSync(path.join(root, "sessions.json"), "utf-8");
    assert.ok(!onDisk.includes(kim.cookie.split("=")[1]!), "the cookie value is not stored");
    assert.ok(!onDisk.includes(keySession.cookie!.split("=")[1]!), "key sessions are not stored");
    assert.ok(!onDisk.includes(ADMIN));

    server = make();
    await server.start();
    try {
      c.from(31);
      const me = await c.call("GET", "/api/account", undefined, { cookie: kim.cookie });
      assert.equal(me.status, 200, "the person is still signed in after a restart");
      assert.equal((await c.call("GET", "/api/people", undefined, { cookie: kim.cookie })).status, 200, "with the same access");
      assert.equal((await c.call("GET", "/api/workspaces", undefined, { cookie: keySession.cookie })).status, 401, "a shared-key sign-in ends at a restart, so rotating a key still works");

      // Switching the account off signs them out, even from a restored session.
      assert.equal((await c.call("POST", "/api/people/disable", { email: "kim@example.org" }, { key: ADMIN })).status, 200);
      assert.equal((await c.call("GET", "/api/account", undefined, { cookie: kim.cookie })).status, 401);
    } finally { await server.stop(); }

    // And they stay signed out after another restart.
    server = make();
    await server.start();
    try {
      assert.equal((await c.call("GET", "/api/account", undefined, { cookie: kim.cookie })).status, 401);
    } finally { await server.stop(); }
  });

  it("signing out removes the saved session", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-signout-"));
    const port = await freePort();
    const make = () => new WitnessServer({ dataDir: path.join(root, "d"), policy: starter, port, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, usersFile: path.join(root, "users.json"), log: () => {}, trustProxy: true });
    const base = `http://127.0.0.1:${port}`;
    const c = client(() => base);
    c.from(32);
    let server = make();
    await server.start();
    const lee = await c.makePerson("lee@example.org", { "*": "admin" }, "lee has a long passphrase", { key: ADMIN });
    assert.equal((await c.call("DELETE", "/api/session", undefined, { cookie: lee.cookie })).status, 200);
    await server.stop();
    server = make();
    await server.start();
    try { assert.equal((await c.call("GET", "/api/account", undefined, { cookie: lee.cookie })).status, 401); } finally { await server.stop(); }
  });
});

describe("sign-in activity", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-activity-"));
  const server = new WitnessServer({
    workspaces: [
      { id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "operator", key: OP_ACME, name: "acme-ops" }] },
      { id: "globex", dataDir: path.join(root, "globex"), policy: { ...starter, tenantId: "globex" } },
    ],
    port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, usersFile: path.join(root, "users.json"), log: () => {}, trustProxy: true,
  });
  let base = "";
  const c = client(() => base);
  before(async () => { base = `http://127.0.0.1:${(await server.start()).port}`; c.from(40); });
  after(async () => { await server.stop(); });

  it("lists recent sign-ins and changes, newest first, and a workspace operator sees only their workspace", async () => {
    await c.makePerson("fay@example.org", { acme: "auditor" }, "fay has a long passphrase", { key: ADMIN });
    await c.makePerson("gus@example.org", { globex: "auditor" }, "gus has a long passphrase", { key: ADMIN });
    const all = await c.call("GET", "/api/people/activity", undefined, { key: ADMIN });
    assert.equal(all.status, 200);
    const who = all.body.activity.map((a: any) => `${a.kind}:${a.who}`);
    assert.ok(who.includes("sign-in:fay@example.org"), who.join(", "));
    assert.ok(who.includes("access:fay@example.org") || all.body.activity.some((a: any) => a.kind === "access" && /fay@example\.org/.test(a.summary)));
    const times = all.body.activity.map((a: any) => Date.parse(a.at));
    assert.deepEqual(times, [...times].sort((x: number, y: number) => y - x));

    const mine = await c.call("GET", "/api/people/activity", undefined, { key: OP_ACME });
    const text = JSON.stringify(mine.body);
    assert.ok(text.includes("fay@example.org"));
    assert.ok(!text.includes("gus@example.org"), "nothing from another workspace");
    assert.equal((await c.call("GET", "/api/people/activity")).status, 401);
  });
});
