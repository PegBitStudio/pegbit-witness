// Production-readiness checks: hosted defaults, public-site headers, and a set of attacks the server must refuse.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { WitnessServer } from "./server.ts";
import { validatePolicy } from "./workspace.ts";

const repo = path.resolve(import.meta.dirname, "..");
const read = (rel: string) => fs.readFileSync(path.join(repo, rel), "utf-8");
const starterPolicy = JSON.parse(read("deploy/hosting/policy.default.json"));

const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-hardening-"));
const dataDir = path.join(root, "data");
const dashboardDir = path.join(root, "dashboard");
fs.mkdirSync(dataDir);
fs.mkdirSync(path.join(dashboardDir, "console"), { recursive: true });
fs.writeFileSync(path.join(dashboardDir, "console", "index.html"), "<title>Dashboard</title>");
fs.writeFileSync(path.join(root, "secret.txt"), "NOT-FOR-THE-WEB");

const opts = (dir: string) => ({
  dataDir: dir, dashboardDir, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "test-key", approvalTimeoutSec: 2,
  log: () => {}, corsOrigins: ["https://console.example"], policy: starterPolicy,
});
const server = new WitnessServer(opts(dataDir));
const lockoutDir = path.join(root, "lockout");
fs.mkdirSync(lockoutDir);
const lockoutServer = new WitnessServer(opts(lockoutDir)); // trustProxy off: the default
let base = "";
let lockBase = "";
let port = 0;
const auth = { "Content-Type": "application/json", Authorization: "Bearer test-key" };

before(async () => {
  port = (await server.start()).port;
  base = `http://127.0.0.1:${port}`;
  lockBase = `http://127.0.0.1:${(await lockoutServer.start()).port}`;
});
after(async () => {
  await server.stop();
  await lockoutServer.stop();
  fs.rmSync(root, { recursive: true, force: true });
});

/** A raw request, so the path reaches the server exactly as written (fetch would tidy ".." away). */
function raw(p: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port, path: p }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    }).on("error", reject);
  });
}

describe("Hosted defaults", () => {
  it("ships a valid starter policy that enforces and registers no agents", () => {
    assert.deepEqual(validatePolicy(starterPolicy), []);
    assert.equal(starterPolicy.mode, "enforce");
    assert.deepEqual(starterPolicy.agents, {});
    assert.deepEqual(starterPolicy.decoys, [], "decoy values must be the customer's own, never shared ones");
    assert.ok(!JSON.stringify(starterPolicy).includes("meridian"), "no demo tenant names");
  });

  it("mounts the starter policy, not the demo one, and trusts only the proxy in front of it", () => {
    const compose = read("deploy/hosting/docker-compose.yml");
    assert.ok(compose.includes("./policy.default.json:/etc/witness/policies/default.json"));
    assert.ok(!/examples\/demo\/policy\.json:/.test(compose));
    assert.ok(compose.includes("--trust-proxy") && compose.includes("--secure-cookies"));
  });

  it("does not leave any hosted workspace in recording-only mode", () => {
    const workspaces = JSON.parse(read("deploy/hosting/workspaces.json")).workspaces;
    for (const w of workspaces) assert.notEqual(w.mode, "watch", `${w.id} must enforce`);
    assert.ok(/failMode:\s*"closed"/.test(read("src/workspace.ts")), "workspace gateways fail closed");
  });

  it("blocks an agent that is not in the policy", async () => {
    const r = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: auth, body: JSON.stringify({ agentId: "stranger", sessionId: "s1", tool: "read_file", args: { path: "a.txt" } }) });
    assert.equal(r.status, 403);
    assert.equal(((await r.json()) as { allowed: boolean }).allowed, false);
  });
});

describe("The outside alarm", () => {
  it("watchdog --once reports an unreachable Witness on the first failed check (cron mode)", () => {
    const alertFile = path.join(root, "watchdog-alerts.jsonl");
    const r = spawnSync(process.execPath, ["--experimental-strip-types", path.join(repo, "src", "cli.ts"), "watchdog", "--once", "--server", "http://127.0.0.1:1"], {
      cwd: repo, encoding: "utf-8", timeout: 60_000, env: { ...process.env, WITNESS_ALERT_FILE: alertFile },
    });
    const output = `${r.stdout}${r.stderr}`;
    assert.ok(/unreachable/i.test(output), `expected an unreachable alert, got: ${output}`);
    assert.notEqual(r.status, 0, "a down Witness must not exit 0");
    assert.ok(fs.existsSync(alertFile) && fs.readFileSync(alertFile, "utf-8").includes("unreachable"), "the alert must be sent");
  });
});

describe("Public site headers", () => {
  it("sends a strict content policy and long HSTS, in step with the Caddyfile", async () => {
    const mod: any = await import(pathToFileURL(path.join(repo, "scripts", "site-headers.js")).href);
    const csp: string = mod.SITE_HEADERS["Content-Security-Policy"];
    for (const must of ["default-src 'self'", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'", "connect-src 'self'"]) assert.ok(csp.includes(must), must);
    assert.ok(!csp.includes("unsafe-eval"), "no eval");
    assert.ok(!/script-src[^;]*https?:/.test(csp), "no outside script hosts");
    const hsts: string = mod.SITE_HEADERS["Strict-Transport-Security"];
    assert.ok(hsts.includes("includeSubDomains") && Number(/max-age=(\d+)/.exec(hsts)![1]) >= 63072000);
    const caddy = read("deploy/hosting/Caddyfile");
    assert.ok(caddy.includes(csp), "Caddyfile must carry the same content policy");
    assert.ok(caddy.includes("max-age=63072000; includeSubDomains"));
  });
});

describe("Attacks the server must refuse", () => {
  it("refuses unauthenticated reads", async () => {
    for (const p of ["/api/chain", "/api/verify", "/api/policy", "/api/policy/history"]) {
      assert.equal((await fetch(`${base}${p}`)).status, 401, p);
    }
  });

  it("does not serve files outside the console, however the path is written", async () => {
    for (const p of ["/console/../../secret.txt", "/console/..%2f..%2fsecret.txt", "/console/%2e%2e/%2e%2e/secret.txt", "/console/..%5c..%5csecret.txt", "/console/%2e%2e%2f%2e%2e%2fsecret.txt"]) {
      const r = await raw(p);
      assert.ok(!r.body.includes("NOT-FOR-THE-WEB"), `${p} leaked a file`);
      assert.notEqual(r.status, 200, p);
    }
  });

  it("refuses an oversized body (413, or the connection is cut while it is still being sent)", async () => {
    let status = 0;
    try {
      const r = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: auth, body: JSON.stringify({ agentId: "a", sessionId: "s", tool: "t", pad: "x".repeat(6 * 1024 * 1024) }) });
      status = r.status;
    } catch (err) {
      const code = (err as { cause?: { code?: string } }).cause?.code;
      assert.ok(code === "ECONNRESET" || code === "UND_ERR_SOCKET" || code === "EPIPE", `unexpected failure ${code}`);
      status = 413;
    }
    assert.equal(status, 413);
    assert.equal((await fetch(`${base}/api/health`)).status, 200, "the server is still up");
  });

  it("answers broken JSON with 400 and no stack trace or file path", async () => {
    const r = await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: auth, body: "{not json" });
    assert.equal(r.status, 400);
    const text = await r.text();
    assert.ok(!/\bat \w+.*\(|\.ts:\d+|node_modules|[A-Z]:\\/.test(text), "no internals in errors");
  });

  it("allows cross-origin calls only from listed origins", async () => {
    const evil = await fetch(`${base}/api/health`, { headers: { Origin: "https://evil.example" } });
    assert.equal(evil.headers.get("access-control-allow-origin"), null);
    const good = await fetch(`${base}/api/health`, { headers: { Origin: "https://console.example" } });
    assert.equal(good.headers.get("access-control-allow-origin"), "https://console.example");
  });

  it("is not changed by a prototype-pollution body", async () => {
    await fetch(`${base}/v1/guard/decide`, { method: "POST", headers: auth, body: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"agentId":"a","sessionId":"s","tool":"t"}' });
    assert.equal(({} as any).polluted, undefined);
  });

  it("sets protective headers and a hardened session cookie", async () => {
    const r = await fetch(`${base}/api/session`, { method: "POST", headers: { "x-forwarded-proto": "https" }, body: JSON.stringify({ apiKey: "test-key" }) });
    assert.equal(r.status, 200);
    const cookie = r.headers.get("set-cookie") ?? "";
    for (const flag of ["HttpOnly", "SameSite=Strict", "Secure", "Path=/"]) assert.ok(cookie.includes(flag), flag);
    assert.equal(r.headers.get("x-frame-options"), "DENY");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.equal(r.headers.get("referrer-policy"), "no-referrer");
  });

  it("locks out guessing even when the caller invents X-Forwarded-For (proxy not trusted)", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 8; i++) {
      const r = await fetch(`${lockBase}/api/session`, { method: "POST", headers: { "X-Forwarded-For": `203.0.113.${i}` }, body: JSON.stringify({ apiKey: `wrong-${i}` }) });
      statuses.push(r.status);
    }
    assert.equal(statuses[0], 401);
    assert.ok(statuses.slice(5).every((s) => s === 429), `expected a lockout by the 6th try, got ${statuses.join(",")}`);
    const right = await fetch(`${lockBase}/api/session`, { method: "POST", headers: { "X-Forwarded-For": "198.51.100.9" }, body: JSON.stringify({ apiKey: "test-key" }) });
    assert.equal(right.status, 429, "a locked-out address stays locked out even with the right key");
  });
});
