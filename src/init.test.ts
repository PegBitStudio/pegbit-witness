// Starter policies and `witness init`: a deployment folder, built the same way every time.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { STARTERS, starterPolicy } from "./starters.ts";
import { buildDeployment, generateKeys } from "./init.ts";
import { checkSetup, parseEnvFile } from "./check.ts";
import { validatePolicy } from "./workspace.ts";

describe("starter policies", () => {
  for (const s of STARTERS) {
    it(`${s.id}: valid, watch mode, no agents, no decoys`, () => {
      const p = starterPolicy(s.id, "acme-bank", "acme-ai");
      assert.deepEqual(validatePolicy(p), []);
      assert.equal(p.mode, "watch");
      assert.deepEqual(p.agents, {});
      assert.deepEqual(p.decoys, []);
      assert.ok(s.notes.length > 0 && s.forWho.length > 10);
    });
  }
  it("says plainly what is wrong with a bad starter or organisation name", () => {
    assert.throws(() => starterPolicy("nope", "acme"), /no starter called "nope"/);
    assert.throws(() => starterPolicy("finance", "Acme Bank"), /lowercase letters/);
  });
});

describe("witness init", () => {
  const make = (over: Partial<Parameters<typeof buildDeployment>[0]> = {}) => buildDeployment({ name: "acme-bank", version: "1.2.3", ...over });

  it("tells people the image is public and how to run witness with only Docker", () => {
    const readme = make().files["README.md"]!;
    assert.doesNotMatch(readme, /token PegBit|docker login/);
    assert.match(readme, /docker pull ghcr\.io\/pegbitstudio\/witness:1\.2\.3/);
    assert.match(readme, /alias witness='docker run .*witness:1\.2\.3 /);
  });

  it("the image carries the update script that the guide mentions", () => {
    const dockerfile = fs.readFileSync(new URL("../deploy/Dockerfile", import.meta.url), "utf-8");
    assert.match(dockerfile, /^COPY deploy\/update-witness\.sh /m);
  });

  it("writes live and staging as separate services with their own volumes and keys", () => {
    const r = make({ starter: "finance", domain: "acme.org" });
    const live = r.files["docker-compose.live.yml"]!;
    const staging = r.files["docker-compose.staging.yml"]!;
    assert.ok(live.includes("name: acme-bank-witness-live-evidence") && staging.includes("name: acme-bank-witness-staging-evidence"));
    assert.ok(live.includes("127.0.0.1:7901:3001") && staging.includes("127.0.0.1:7904:3001"), "bound to this machine only");
    assert.ok(!/ports:\s*\n\s*- "\d+:/.test(live), "no port open to the world");
    const ws = JSON.parse(r.files["workspaces.live.json"]!);
    assert.deepEqual(ws.workspaces[0].keys.map((k: { role: string }) => k.role).sort(), ["agent", "approver", "auditor", "operator"]);
    assert.equal(ws.workspaces[0].proxy.upstreamKeyEnv, "ACME_BANK_LIVE_PROVIDER_KEY");
    assert.ok(ws.workspaces[0].silenceAlert);
    assert.ok(r.files["Caddyfile.snippet"]!.includes("witness.acme.org") && r.files["Caddyfile.snippet"]!.includes("witness-staging.acme.org"));
  });

  it("puts no secret anywhere, and every variable the compose files need is in .env.example", () => {
    const r = make();
    const example = r.files[".env.example"]!;
    for (const line of example.split("\n")) if (/KEY=|SECRET/.test(line) && !line.startsWith("#")) assert.match(line, /=$/, `a value in .env.example: ${line}`);
    const used = new Set<string>();
    for (const f of ["docker-compose.live.yml", "docker-compose.staging.yml"]) for (const m of r.files[f]!.matchAll(/\$\{([A-Z0-9_]+)[:?-]/g)) used.add(m[1]!);
    const defined = new Set([...example.matchAll(/^([A-Z0-9_]+)=/gm)].map((m) => m[1]!));
    for (const v of used) assert.ok(defined.has(v), `${v} is used by a compose file but missing from .env.example`);
  });

  it("apps-bring-key leaves the provider key out", () => {
    const r = make({ appsBringKey: true });
    assert.ok(!r.files[".env.example"]!.includes("PROVIDER_KEY"));
    assert.equal(JSON.parse(r.files["workspaces.live.json"]!).workspaces[0].proxy.upstreamKeyEnv, undefined);
  });

  it("a generated folder passes `witness check` once the provider key is filled in", async () => {
    const r = make({ starter: "customer-support" });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-init-"));
    for (const [f, t] of Object.entries(r.files)) fs.writeFileSync(path.join(dir, f), t);
    const keys = generateKeys(r.keyVariables);
    const env = parseEnvFile(r.files[".env.example"]!);
    for (const v of Object.keys(env)) if (keys[v]) env[v] = keys[v]!;
    env.WITNESS_API_KEY = keys.ACME_BANK_STAGING_ADMIN_KEY!;
    env.WITNESS_DASHBOARD_URL = "https://witness-staging.example.org/console/";
    env.ACME_BANK_STAGING_PROVIDER_KEY = "sk-ant-api03-" + "x".repeat(40);
    for (const stage of ["live", "staging"]) {
      const items = await checkSetup({ config: path.join(dir, `workspaces.${stage}.json`), env: { ...env, ...(stage === "live" ? { ACME_BANK_LIVE_PROVIDER_KEY: env.ACME_BANK_STAGING_PROVIDER_KEY! } : {}) }, skipPorts: true, containerPaths: true });
      assert.deepEqual(items.filter((i) => i.level === "problem").map((i) => i.title), [], stage);
    }
  });

  it("generates different random keys, and the CLI refuses to overwrite a folder with files in it", () => {
    const a = generateKeys(["A", "B"]);
    assert.notEqual(a.A, a.B);
    assert.ok(a.A!.length >= 32);
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "witness-init-cli-"));
    const cli = path.resolve(import.meta.dirname, "cli.ts");
    const first = spawnSync(process.execPath, ["--experimental-strip-types", cli, "init", "acme-bank", "--out", path.join(out, "x"), "--generate-env"], { encoding: "utf-8" });
    assert.equal(first.status, 0, first.stderr);
    const env = fs.readFileSync(path.join(out, "x", ".env"), "utf-8");
    assert.ok(/ACME_BANK_LIVE_AGENT_KEY=[0-9a-f]{64}/.test(env));
    const again = spawnSync(process.execPath, ["--experimental-strip-types", cli, "init", "acme-bank", "--out", path.join(out, "x")], { encoding: "utf-8" });
    assert.equal(again.status, 1);
    assert.match(again.stderr, /already has files/);
  });
});
