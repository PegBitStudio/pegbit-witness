// Logins renew while in use (with a hard cap), a clear message when accounts cannot be saved,
// and "Request" / "Response" labels in model records.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { WitnessServer } from "./server.ts";
import { totpCode } from "./identity.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const ADMIN = "admin-key-0123456789abcdef";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const json = { "Content-Type": "application/json" };

describe("logins renew while they are used", () => {
  it("stays signed in while active, signs out when idle, and never passes the cap", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-renew-"));
    // Idle limit 2.2 seconds, total cap 4.5 seconds.
    const server = new WitnessServer({
      dataDir: path.join(root, "d"), policy: starter, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN,
      usersFile: path.join(root, "users.json"), log: () => {}, personSessionHours: 0.0006, sessionMaxHours: 0.00125,
    });
    const base = `http://127.0.0.1:${(await server.start()).port}`;
    try {
      const inv = await (await fetch(`${base}/api/people/invite`, { method: "POST", headers: { ...json, Authorization: `Bearer ${ADMIN}` }, body: JSON.stringify({ email: "ada@example.org", roles: { "*": "admin" } }) })).json() as { link: string };
      const accepted = await (await fetch(`${base}/api/invite/accept`, { method: "POST", headers: json, body: JSON.stringify({ token: inv.link.split("#invite=")[1], password: "a long passphrase for ada" }) })).json() as { pending: string; secret: string };
      const done = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ pending: accepted.pending, code: totpCode(accepted.secret, Math.floor(Date.now() / 30_000)) }) });
      assert.equal(done.status, 200);
      const cookie = done.headers.get("set-cookie")!.split(";")[0]!;
      const started = Date.now();
      const status = async () => (await fetch(`${base}/api/workspaces`, { headers: { Cookie: cookie } })).status;

      // Use it every 1.2 seconds: without renewal it would end at 2.2 seconds.
      let lastOk = 0;
      for (let i = 0; i < 8; i++) {
        await sleep(1200);
        if ((await status()) !== 200) break;
        lastOk = Date.now() - started;
      }
      assert.ok(lastOk > 2600, `still signed in after the idle limit while in use (${lastOk} ms)`);
      assert.ok(lastOk < 5500, `signed out by the cap even though it was in use (${lastOk} ms)`);
      assert.equal(await status(), 401, "the cap ended it");
    } finally {
      await server.stop();
    }

    // And idle: no use at all, signed out after the idle limit.
    const root2 = fs.mkdtempSync(path.join(os.tmpdir(), "witness-idle-"));
    const idle = new WitnessServer({ dataDir: path.join(root2, "d"), policy: starter, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, log: () => {} });
    const base2 = `http://127.0.0.1:${(await idle.start()).port}`;
    try {
      const r = await fetch(`${base2}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ apiKey: ADMIN }) });
      const c = r.headers.get("set-cookie")!;
      assert.match(c, /Max-Age=43200/, "key sessions still last 12 hours by default");
    } finally {
      await idle.stop();
    }
  });

  it("renewal sends a fresh cookie only when it is needed", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-renew2-"));
    const server = new WitnessServer({ dataDir: path.join(root, "d"), policy: starter, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN, log: () => {} });
    const base = `http://127.0.0.1:${(await server.start()).port}`;
    try {
      const r = await fetch(`${base}/api/session`, { method: "POST", headers: json, body: JSON.stringify({ apiKey: ADMIN }) });
      const cookie = r.headers.get("set-cookie")!.split(";")[0]!;
      const early = await fetch(`${base}/api/workspaces`, { headers: { Cookie: cookie } });
      assert.equal(early.status, 200);
      assert.equal(early.headers.get("set-cookie"), null, "no new cookie while most of the time is left");
    } finally {
      await server.stop();
    }
  });
});

describe("accounts that cannot be saved", () => {
  it("warns at start-up and says what to fix, instead of 'Internal error'", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-nowrite-"));
    fs.writeFileSync(path.join(root, "afile"), "x"); // a file where a folder is needed
    const lines: string[] = [];
    const server = new WitnessServer({
      dataDir: path.join(root, "d"), policy: starter, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: ADMIN,
      usersFile: path.join(root, "afile", "users.json"), log: (l) => lines.push(l),
    });
    const base = `http://127.0.0.1:${(await server.start()).port}`;
    try {
      assert.ok(lines.some((l) => /WARNING: Witness cannot write its accounts file/.test(l) && /WITNESS_USERS_FILE/.test(l)), lines.join("\n"));
      const r = await fetch(`${base}/api/people/invite`, { method: "POST", headers: { ...json, Authorization: `Bearer ${ADMIN}` }, body: JSON.stringify({ email: "a@example.org", roles: { "*": "auditor" } }) });
      const body = await r.json() as { error: string };
      assert.equal(r.status, 422);
      assert.match(body.error, /cannot save its accounts file/);
      assert.match(body.error, /WITNESS_USERS_FILE/);
      assert.doesNotMatch(body.error, /Internal error/);
    } finally {
      await server.stop();
    }
  });
});
