import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import nodeCrypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { UserStore, checkPassword, hashPassword, rolesFromGroups, totpCode, verifyTotp } from "./identity.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";

const policy: WitnessPolicyFile = { tenantId: "altar", tools: { fetch_doc: { capabilities: ["read"] } }, agents: { a: { allowedTools: ["fetch_doc"] } } };
const json = { "Content-Type": "application/json" };
const cookieOf = (res: Response) => /witness_session[A-Za-z0-9_]*=([^;]+)/.exec(res.headers.get("set-cookie") ?? "")?.[1];
/** The whole "name=value" a browser sends back (the name is different for each deployment). */
const cookiePair = (res: Response) => /(witness_session[A-Za-z0-9_]*=[^;]+)/.exec(res.headers.get("set-cookie") ?? "")?.[1];

describe("Authenticator codes and passwords", () => {
  it("matches the RFC 6238 test vector", () => {
    // Secret "12345678901234567890"; at 59 s the 8-digit code is 94287082.
    assert.equal(totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1), "287082");
  });

  it("accepts the current code with a little clock drift, and nothing else", () => {
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const now = Date.now();
    const step = Math.floor(now / 30_000);
    assert.equal(verifyTotp(secret, totpCode(secret, step), now), step);
    assert.equal(verifyTotp(secret, totpCode(secret, step - 1), now), step - 1);
    assert.equal(verifyTotp(secret, totpCode(secret, step - 3), now), null);
    assert.equal(verifyTotp(secret, "12345", now), null);
  });

  it("hashes passwords so the same password never looks the same twice", () => {
    const a = hashPassword("correct horse battery");
    assert.notEqual(a, hashPassword("correct horse battery"));
    assert.ok(checkPassword("correct horse battery", a));
    assert.ok(!checkPassword("Correct horse battery", a));
  });

  it("gives each person the highest role their groups allow", () => {
    const map = [
      { group: "Witness Auditors", role: "auditor" as const },
      { group: "Witness Approvers", role: "approver" as const },
      { group: "Altar Ops", role: "operator" as const, workspace: "altar" },
      { group: "IT Admins", role: "admin" as const },
    ];
    assert.deepEqual(rolesFromGroups(["Witness Auditors", "Witness Approvers"], map), { "*": "approver" });
    assert.deepEqual(rolesFromGroups(["Witness Auditors", "Altar Ops"], map), { "*": "auditor", altar: "operator" });
    assert.deepEqual(rolesFromGroups(["IT Admins"], map), { "*": "admin" });
    assert.deepEqual(rolesFromGroups(["Marketing"], map), {});
  });
});

describe("Named accounts: password and authenticator app", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "users-"));
  const usersFile = path.join(dir, "users.json");
  const store = new UserStore(usersFile);
  const admin = "admin-emergency-key-0123456789";
  const agentKey = "agent-key-0123456789";
  const approverKey = "approver-key-0123456789";
  let server: WitnessServer;
  let base = "";

  before(async () => {
    store.put({ email: "grace@altar.example", passwordHash: hashPassword("a long enough password"), roles: { "*": "approver" }, createdAt: new Date().toISOString() });
    store.put({ email: "olu@altar.example", passwordHash: hashPassword("another long password"), roles: { default: "operator" }, createdAt: new Date().toISOString() });
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: path.join(dir, "data"), policy, apiKey: admin,
      usersFile, sharedSignIn: false, trustProxy: true,
      keys: [{ role: "agent", key: agentKey }, { role: "approver", key: approverKey, name: "shared-approvers" }],
    });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const signIn = async (email: string, password: string) => {
    const first = await (await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ email, password }) })).json();
    return first as { mfa?: string; pending?: string; secret?: string; error?: string };
  };
  const code = (secret: string, offset = 0) => totpCode(secret, Math.floor(Date.now() / 30_000) + offset);

  it("tells the console which ways to sign in exist", async () => {
    const s = await (await fetch(`${base}/api/session`)).json();
    assert.deepEqual(s.methods, { key: true, keyEmergencyOnly: true, password: true, forgot: false, sso: null });
  });

  it("sets up the authenticator at first sign-in, then needs a fresh code every time", async () => {
    const first = await signIn("Grace@Altar.example", "a long enough password");
    assert.equal(first.mfa, "setup");
    assert.match(first.secret!, /^[A-Z2-7]{32}$/);
    const wrong = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: first.pending, code: "000000" }) });
    assert.equal(wrong.status, 401);
    const usedCode = code(first.secret!);
    const ok = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: first.pending, code: usedCode }) });
    assert.equal(ok.status, 200);
    assert.ok(cookieOf(ok));
    assert.ok(store.get("grace@altar.example")!.totpSecret, "the authenticator is saved");

    const again = await signIn("grace@altar.example", "a long enough password");
    assert.equal(again.mfa, "code");
    assert.equal(again.secret, undefined, "the secret is never shown again");
    const replay = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: again.pending, code: usedCode }) });
    assert.equal(replay.status, 401, "a code already used cannot be used again");
    const next = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: again.pending, code: code(first.secret!, 1) }) });
    assert.equal(next.status, 200);
  });

  it("gives the same answer for a wrong password and an unknown account", async () => {
    const a = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ email: "grace@altar.example", password: "wrong password here" }) });
    const b = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ email: "nobody@altar.example", password: "wrong password here" }) });
    assert.equal(a.status, 401);
    assert.equal(b.status, 401);
    assert.equal((await a.json()).error, (await b.json()).error);
  });

  it("seals what a person does with their own email, and their sign-in", async () => {
    const first = await signIn("olu@altar.example", "another long password");
    const res = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: first.pending, code: code(first.secret!) }) });
    const cookie = { Cookie: cookiePair(res)!, ...json };
    const put = await fetch(`${base}/api/policy`, { method: "PUT", headers: cookie, body: JSON.stringify({ policy, actor: "someone else", reason: "test" }) });
    assert.equal(put.status, 200);
    const chain = (await (await fetch(`${base}/api/chain`, { headers: cookie })).json()).chain;
    assert.ok(chain.some((e: { operation: string; subjectId: string }) => e.operation === "policy_changed" && e.subjectId === "olu@altar.example"), "the change carries the person's own email, not what they typed");
    assert.ok(chain.some((e: { operation: string; subjectId: string }) => e.operation === "console_sign_in" && e.subjectId === "olu@altar.example"));
  });

  it("ends a disabled person's open session", async () => {
    const first = await signIn("olu@altar.example", "another long password");
    const u = store.get("olu@altar.example")!;
    const res = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: first.pending, code: code(u.totpSecret!, 1) }) });
    // The previous test used this step; the next one is still within the drift window.
    assert.equal(res.status, 200);
    const cookie = { Cookie: cookiePair(res)! };
    assert.equal((await fetch(`${base}/api/status`, { headers: cookie })).status, 200);
    store.put({ ...store.get("olu@altar.example")!, disabled: true });
    // Force the periodic check to run now.
    for (const s of (server as unknown as { sessions: Map<string, { person?: { checked: number } }> }).sessions.values()) if (s.person) s.person.checked = 0;
    assert.equal((await fetch(`${base}/api/status`, { headers: cookie })).status, 401);
  });

  it("with shared sign-in off, role keys stop working for people but agents keep theirs", async () => {
    assert.equal((await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ apiKey: approverKey }) })).status, 401);
    assert.equal((await fetch(`${base}/api/status`, { headers: { Authorization: `Bearer ${approverKey}` } })).status, 401);
    const decide = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: { Authorization: `Bearer ${agentKey}`, ...json }, body: JSON.stringify({ agentId: "a", sessionId: "s", tool: "fetch_doc", args: {} }) });
    assert.equal(decide.status, 200);
  });

  it("keeps the admin key as an emergency way in, and seals every use", async () => {
    // From its own address: earlier tests' wrong attempts rightly throttle 127.0.0.1.
    const res = await fetch(`${base}/api/session`, { method: "POST", headers: { ...json, "X-Forwarded-For": "10.9.9.9" }, body: JSON.stringify({ apiKey: admin }) });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).emergency, true);
    const chain = (await (await fetch(`${base}/api/chain`, { headers: { Authorization: `Bearer ${admin}` } })).json()).chain;
    assert.ok(chain.some((e: { operation: string; subjectId: string }) => e.operation === "console_sign_in" && e.subjectId === "emergency admin key"));
  });

  it("locks an account after repeated wrong passwords, whatever address they come from", async () => {
    store.put({ email: "target@altar.example", passwordHash: hashPassword("the real password!"), roles: { "*": "auditor" }, createdAt: new Date().toISOString() });
    const try_ = (ip: string) => fetch(`${base}/api/session`, { method: "POST", headers: { ...json, "X-Forwarded-For": ip }, body: JSON.stringify({ email: "target@altar.example", password: "guess guess guess" }) });
    for (let i = 0; i < 5; i++) await try_(`10.0.0.${i}`);
    const locked = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ email: "target@altar.example", password: "the real password!" }) });
    assert.equal(locked.status, 429, "even the right password waits once the account is under attack");
  });
});

describe("Company login (OpenID Connect)", () => {
  const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const { privateKey: strangerKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sso-"));
  let idp: http.Server;
  let issuer = "";
  let server: WitnessServer;
  let base = "";
  /** What the pretend provider says about the next person: claims, and whether to sign with a stranger's key. */
  let next: { claims: Record<string, unknown>; forge?: boolean } = { claims: {} };
  const codes = new Map<string, string>();

  const sign = (claims: Record<string, unknown>, key: nodeCrypto.KeyObject) => {
    const head = Buffer.from(JSON.stringify({ alg: "RS256", kid: "k1", typ: "JWT" })).toString("base64url");
    const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
    return `${head}.${body}.${nodeCrypto.sign("RSA-SHA256", Buffer.from(`${head}.${body}`), key).toString("base64url")}`;
  };

  before(async () => {
    idp = http.createServer(async (req, res) => {
      const u = new URL(req.url!, issuer);
      const send = (o: unknown) => { res.writeHead(200, json); res.end(JSON.stringify(o)); };
      if (u.pathname === "/.well-known/openid-configuration") return send({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` });
      if (u.pathname === "/jwks") return send({ keys: [jwk] });
      if (u.pathname === "/token") {
        let raw = "";
        for await (const c of req) raw += c;
        const form = new URLSearchParams(raw);
        const auth = Buffer.from(String(req.headers.authorization).replace("Basic ", ""), "base64").toString();
        if (auth !== "witness-app:app-secret" || !form.get("code_verifier")) { res.writeHead(401); res.end(); return; }
        const nonce = codes.get(form.get("code")!);
        const now = Math.floor(Date.now() / 1000);
        return send({ id_token: sign({ iss: issuer, aud: "witness-app", exp: now + 300, iat: now, nonce, ...next.claims }, next.forge ? strangerKey : privateKey) });
      }
      res.writeHead(404); res.end();
    });
    await new Promise<void>((r) => idp.listen(0, "127.0.0.1", r));
    issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
    server = new WitnessServer({
      port: 0, anchorIntervalSec: 0, offlineTsa: true, log: () => {}, dataDir: path.join(dir, "data"), policy, apiKey: "admin-emergency-key-0123456789",
      oidc: {
        issuer, clientId: "witness-app", clientSecret: "app-secret", redirectUri: "http://witness.local/api/sso/callback", label: "Microsoft",
        roleMap: [{ group: "Witness Approvers", role: "approver" }, { group: "IT Admins", role: "admin" }], allowedDomains: ["altar.example"],
      },
    });
    base = `http://127.0.0.1:${(await server.start()).port}`;
  });
  after(async () => {
    await server.stop();
    await new Promise<void>((r) => idp.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /** Walk the browser through: start, "log in" at the provider, come back. */
  const login = async (claims: Record<string, unknown>, opts: { forge?: boolean; wrongState?: boolean } = {}) => {
    next = { claims, ...(opts.forge ? { forge: true } : {}) };
    const start = await fetch(`${base}/api/sso/start`, { redirect: "manual" });
    assert.equal(start.status, 302);
    const to = new URL(start.headers.get("location")!);
    assert.equal(to.searchParams.get("code_challenge_method"), "S256");
    const state = to.searchParams.get("state")!;
    const code = nodeCrypto.randomBytes(8).toString("hex");
    codes.set(code, to.searchParams.get("nonce")!);
    const ssoCookie = /witness_sso=([^;]+)/.exec(start.headers.get("set-cookie")!)![1];
    return fetch(`${base}/api/sso/callback?code=${code}&state=${opts.wrongState ? "other" : state}`, { redirect: "manual", headers: { Cookie: `witness_sso=${ssoCookie}` } });
  };

  it("offers company login on the sign-in screen", async () => {
    const s = await (await fetch(`${base}/api/session`)).json();
    assert.deepEqual(s.methods.sso, { label: "Microsoft" });
  });

  it("signs a person in with the role their group gives, under their own email", async () => {
    const back = await login({ email: "Ama@Altar.example", name: "Ama", groups: ["Witness Approvers", "Choir"] });
    assert.equal(back.status, 302);
    assert.equal(back.headers.get("location"), "/console/");
    const cookie = { Cookie: cookiePair(back)! };
    const ws = await (await fetch(`${base}/api/workspaces`, { headers: cookie })).json();
    assert.equal(ws.workspaces[0].role, "approver");
    assert.equal(ws.workspaces[0].keyName, "ama@altar.example");
    assert.equal((await fetch(`${base}/api/policy`, { method: "PUT", headers: { ...cookie, ...json }, body: "{}" })).status, 403, "an approver cannot change policy");
  });

  it("turns away people in no Witness group, from other domains, or with a forged token", async () => {
    for (const [claims, opts, why] of [
      [{ email: "sam@altar.example", groups: ["Choir"] }, {}, /not in a group/],
      [{ email: "eve@elsewhere.example", groups: ["IT Admins"] }, {}, /not in an allowed domain/],
      [{ email: "eve@altar.example", groups: ["IT Admins"] }, { forge: true }, /signature/],
      [{ email: "eve@altar.example", groups: ["IT Admins"] }, { wrongState: true }, /did not start in this browser/],
    ] as const) {
      const back = await login(claims, opts);
      assert.equal(back.status, 302);
      const loc = decodeURIComponent(back.headers.get("location")!);
      assert.match(loc, why);
      assert.equal(cookieOf(back), undefined, `no session: ${why}`);
    }
  });

  it("gives admins every workspace", async () => {
    const back = await login({ email: "it@altar.example", groups: ["IT Admins"] });
    const ws = await (await fetch(`${base}/api/workspaces`, { headers: { Cookie: cookiePair(back)! } })).json();
    assert.equal(ws.admin, true);
  });
});
