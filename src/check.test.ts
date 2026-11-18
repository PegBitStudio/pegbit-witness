// `witness check`: every problem in a setup, found before starting it.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { checkSetup, parseEnvFile, summarise, type CheckItem } from "./check.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const titles = (items: readonly CheckItem[], level: CheckItem["level"]) => items.filter((i) => i.level === level).map((i) => i.title);
const KEY = (n: string) => `${n}-key-0123456789abcdef`;

function setup(over: { workspace?: Record<string, unknown>; env?: Record<string, string>; policy?: unknown } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-check-"));
  fs.writeFileSync(path.join(dir, "policy.json"), JSON.stringify(over.policy ?? { ...starter, tenantId: "acme" }));
  const workspace = {
    id: "acme", dataDir: path.join(dir, "data"), policy: "policy.json",
    keys: [{ role: "agent", name: "app", keyEnv: "ACME_AGENT" }, { role: "auditor", name: "audit", keyEnv: "ACME_AUDIT" }],
    proxy: { port: 0, upstream: "https://api.anthropic.com", upstreamKeyEnv: "ACME_PROVIDER" },
    alerts: [{ type: "file", path: path.join(dir, "alerts.jsonl") }], silenceAlert: "60@23-6,360", ...over.workspace,
  };
  fs.writeFileSync(path.join(dir, "workspaces.json"), JSON.stringify({ workspaces: [workspace] }, null, 2));
  const env: Record<string, string> = {
    WITNESS_API_KEY: KEY("admin"), ACME_AGENT: KEY("agent"), ACME_AUDIT: KEY("audit"), ACME_PROVIDER: "sk-ant-api03-realisticvalue",
    WITNESS_DASHBOARD_URL: "https://witness.example/console/", WITNESS_USERS_FILE: path.join(dir, "users.json"), ...over.env,
  };
  return { dir, config: path.join(dir, "workspaces.json"), env };
}

describe("a good setup", () => {
  it("passes, says what it checked, and prints no key", async () => {
    const t = setup();
    const items = await checkSetup({ config: t.config, env: t.env, skipPorts: true });
    assert.deepEqual(titles(items, "problem"), []);
    const text = JSON.stringify(items);
    assert.ok(titles(items, "ok").some((x) => /evidence folder can be written/.test(x)));
    assert.ok(titles(items, "ok").some((x) => /policy is valid/.test(x)));
    assert.ok(titles(items, "ok").some((x) => /AI provider key looks right/.test(x)));
    for (const v of Object.values(t.env)) if (/key/i.test(v)) assert.ok(!text.includes(v), "no key value in the output");
    assert.equal(summarise(items).problems, 0);
  });
});

describe("a setup with many mistakes", () => {
  it("lists every one of them at once, in plain words", async () => {
    const t = setup({
      workspace: {
        keys: [{ role: "agent", name: "app", keyEnv: "ACME_AGENT" }, { role: "auditor", name: "audit", keyEnv: "ACME_AGENT" }, { role: "operator", name: "ops", keyEnv: "NOT_SET" }, { role: "approver", name: "short", keyEnv: "ACME_SHORT" }, { role: "auditor", name: "admin-copy", keyEnv: "ACME_ADMIN_COPY" }, { role: "agent", key: "inline-secret-in-the-file" }],
        proxy: { port: 0, upstream: "https://api.anthropic.com", upstreamKeyEnv: "ACME_PROVIDER", upstreamKeyEnvv: "typo" },
        silenceAlert: "soon", colour: "blue", alerts: [],
      },
      env: { ACME_PROVIDER: "ab".repeat(32), ACME_SHORT: "short", ACME_ADMIN_COPY: KEY("admin"), WITNESS_SMTP_URL: "smtp://user:pw@mail.example:587", WITNESS_ALERT_EMAIL: "ops@example.org", WITNESS_SILENCE_ALERT: "0" },
      policy: { ...starter, tenantId: "" },
    });
    const items = await checkSetup({ config: t.config, env: t.env, skipPorts: true });
    const problems = titles(items, "problem").join("\n");
    assert.match(problems, /the audit?or key "audit" has the same value as ACME_AGENT|has the same value as ACME_AGENT/, problems);
    assert.match(problems, /environment variable NOT_SET is not set/);
    assert.match(problems, /ACME_SHORT is too short/);
    assert.match(problems, /same value as the admin key/);
    assert.match(problems, /is written in the file/);
    assert.match(problems, /the AI provider key looks wrong/);
    assert.match(problems, /the policy has problems/);
    assert.match(problems, /silence alert cannot be read/);
    assert.match(problems, /WITNESS_ALERT_EMAIL needs email sending|WITNESS_SMTP_URL is set but WITNESS_MAIL_FROM is not/);
    assert.match(problems, /WITNESS_SILENCE_ALERT cannot be read/);
    const warnings = titles(items, "warning").join("\n");
    assert.match(warnings, /"upstreamKeyEnvv"|"colour"/);
    assert.ok(summarise(items).problems >= 8);
    // The key that is wrong is explained, and never quoted.
    const detail = items.find((i) => /AI provider key looks wrong/.test(i.title))!.detail!;
    assert.match(detail, /sk-ant-/);
    assert.ok(!JSON.stringify(items).includes("ab".repeat(32)));
  });

  it("warns when nobody would be told about an alert, and says why that matters for a silence alert", async () => {
    const quiet = setup({ workspace: { alerts: [] } });
    const items = await checkSetup({ config: quiet.config, env: quiet.env, skipPorts: true });
    const w = items.find((i) => /nobody will be told about alerts/.test(i.title));
    assert.ok(w, "warned");
    assert.match(w!.detail!, /silence alert is set, but there is nowhere to send it/);
    const plain = setup({ workspace: { alerts: [], silenceAlert: undefined } });
    const again = await checkSetup({ config: plain.config, env: plain.env, skipPorts: true });
    assert.match(again.find((i) => /nobody will be told about alerts/.test(i.title))!.detail!, /no Slack, Teams, email or webhook/);
  });

  it("says the policy file is not read after the first start, and refuses a changed organisation", async () => {
    const t = setup();
    fs.mkdirSync(path.join(t.dir, "data"), { recursive: true });
    fs.writeFileSync(path.join(t.dir, "data", "policy-history.jsonl"), JSON.stringify({ version: 3, policy: { tenantId: "someone-else" } }) + "\n");
    const items = await checkSetup({ config: t.config, env: t.env, skipPorts: true });
    assert.ok(titles(items, "problem").some((x) => /the organisation in the policy \("acme"\) is not the one already recorded \("someone-else"\)/.test(x)));
    assert.ok(titles(items, "info").some((x) => /policy file is read only on the first start/.test(x)));
  });

  it("finds a missing admin key beyond this machine, a duplicate port, and a port already in use", async () => {
    const t = setup({ workspace: { proxy: { port: 38771, upstream: "https://api.anthropic.com", upstreamKeyEnv: "ACME_PROVIDER" } }, env: { WITNESS_API_KEY: "" } });
    const busy = net.createServer();
    await new Promise<void>((r) => busy.listen(38771, "127.0.0.1", () => r()));
    try {
      const open = await checkSetup({ config: t.config, env: { ...t.env, WITNESS_API_KEY: "" }, host: "0.0.0.0", port: 38771 });
      assert.ok(titles(open, "problem").some((x) => /No admin key/.test(x)), "refused on 0.0.0.0 with no admin key");
      assert.ok(titles(open, "warning").some((x) => /Cookies are not marked Secure/.test(x)));
      assert.ok(titles(open, "problem").some((x) => /Port 38771 is used twice/.test(x)));
      const local = await checkSetup({ config: t.config, env: { ...t.env, WITNESS_API_KEY: "" }, host: "127.0.0.1", port: 38772 });
      assert.ok(titles(local, "problem").some((x) => /Port 38771 \(the acme gateway\) is already in use/.test(x)));
      assert.ok(!titles(local, "problem").some((x) => /No admin key/.test(x)), "fine on this machine only");
      const skipped = await checkSetup({ config: t.config, env: t.env, host: "127.0.0.1", port: 38772, skipPorts: true });
      assert.ok(!titles(skipped, "problem").some((x) => /already in use/.test(x)));
    } finally { await new Promise<void>((r) => busy.close(() => r())); }
  });

  it("with --online, asks the AI provider whether it accepts the key", async () => {
    const t = setup();
    const refused = await checkSetup({ config: t.config, env: t.env, skipPorts: true, online: true, fetch: (async () => new Response("{}", { status: 401 })) as typeof fetch });
    assert.ok(titles(refused, "problem").some((x) => /the AI provider REFUSED the key/.test(x)));
    const accepted = await checkSetup({ config: t.config, env: t.env, skipPorts: true, online: true, fetch: (async () => new Response("{}", { status: 200 })) as typeof fetch });
    assert.ok(titles(accepted, "ok").some((x) => /the AI provider accepted the key/.test(x)));
    const offline = await checkSetup({ config: t.config, env: t.env, skipPorts: true, online: true, fetch: (async () => { throw new Error("ENOTFOUND"); }) as typeof fetch });
    assert.ok(titles(offline, "warning").some((x) => /could not ask the AI provider/.test(x)) && !titles(offline, "problem").length, "no network is not a problem with the setup");
  });

  it("reports an unreadable or missing settings file instead of crashing", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-check-bad-"));
    fs.writeFileSync(path.join(dir, "bad.json"), "{ not json");
    assert.ok(titles(await checkSetup({ config: path.join(dir, "bad.json"), env: {}, skipPorts: true }), "problem").some((x) => /not valid JSON/.test(x)));
    assert.ok(titles(await checkSetup({ config: path.join(dir, "missing.json"), env: {}, skipPorts: true }), "problem").some((x) => /Cannot find the settings file/.test(x)));
    assert.ok(titles(await checkSetup({ env: {}, skipPorts: true }), "problem").some((x) => /Nothing to check yet/.test(x)));
  });
});

describe("the command line", () => {
  it("reads a .env file, prints the result, and exits 0 for a good setup and 1 for a bad one", () => {
    const t = setup();
    const envFile = path.join(t.dir, ".env");
    fs.writeFileSync(envFile, Object.entries(t.env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n# a comment\n");
    const run = (...a: string[]) => spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", "check", ...a], { cwd: repo, encoding: "utf-8", timeout: 60_000, env: { PATH: process.env.PATH ?? "" } });
    const good = run("--config", t.config, "--env-file", envFile, "--skip-ports");
    assert.equal(good.status, 0, good.stdout + good.stderr);
    assert.match(good.stdout, /No problems found/);
    assert.match(good.stdout, /nothing is started or changed/);
    for (const v of Object.values(t.env)) if (/key/i.test(v)) assert.ok(!good.stdout.includes(v), "no key printed");

    const bad = run("--config", t.config, "--skip-ports");
    assert.equal(bad.status, 1, "without the .env the keys are missing");
    assert.match(bad.stdout, /problems? to fix before starting/);
    assert.match(bad.stdout, /is not set/);
  });

  it("parses a .env file without expanding anything", () => {
    assert.deepEqual(parseEnvFile('A=1\n# c\nB="two words"\nC=\'x\'\nD=a=b\n\nBAD LINE\n'), { A: "1", B: "two words", C: "x", D: "a=b" });
  });
});
