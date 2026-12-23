// Policy handling: no demo policy by default (#19), and a warning when the policy file is being ignored (#20).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { WitnessServer } from "./server.ts";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const cli = (args: string[], env: Record<string, string> = {}, timeout = 15000) =>
  spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", "serve", ...args], {
    cwd: repo, encoding: "utf-8", timeout, env: { ...process.env, WITNESS_TRIAL_POLICY: "", ...env },
  });

describe("no demo policy by default (#19)", () => {
  it("stops with a plain message when the policy file is missing", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-nopolicy-"));
    const r = cli(["--policy", path.join(dir, "nope.json"), "--data", path.join(dir, "d"), "--port", "0"]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /No policy file at/);
    assert.match(r.stderr, /WITNESS_TRIAL_POLICY=1/);
    assert.ok(!fs.existsSync(path.join(dir, "d")), "nothing is created on disk");
  });

  it("uses the demo policy only when a trial is asked for, and says so loudly", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-trial-"));
    const r = cli(["--policy", path.join(dir, "nope.json"), "--data", path.join(dir, "d"), "--port", "0"], { WITNESS_TRIAL_POLICY: "1" }, 6000);
    assert.match(r.stderr, /TRIAL MODE/);
    assert.doesNotMatch(r.stderr, /No policy file at/);
  });

  it("the image does not put the demo policy on the default path", () => {
    const dockerfile = fs.readFileSync(path.join(repo, "deploy/Dockerfile"), "utf-8");
    assert.doesNotMatch(dockerfile, /COPY examples\/demo\/policy\.json \/etc\/witness/);
    assert.match(dockerfile, /\/app\/examples\/demo\/policy\.json/);
  });
});

describe("policy file ignored after first start (#20)", () => {
  const key = "test-key-0123456789";
  const base = (dataDir: string, policy: unknown) => ({
    dataDir, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: key, log: () => {}, policy: policy as never,
  });
  const status = async (port: number) =>
    (await (await fetch(`http://127.0.0.1:${port}/api/status`, { headers: { Authorization: `Bearer ${key}` } })).json()) as { policyFileIgnored: boolean; policyVersion: number };

  it("warns once the file differs from the active policy, and not when they match", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-ignored-"));
    const warnings: string[] = [];
    const realWarn = console.warn;
    console.warn = (...a: unknown[]) => { warnings.push(a.join(" ")); };
    try {
      // First start: the file becomes version 1.
      const s1 = new WitnessServer(base(dir, starter));
      const p1 = (await s1.start()).port;
      assert.equal((await status(p1)).policyFileIgnored, false);
      // Change the policy through the API, as an operator would.
      const changed = { ...starter, mode: starter.mode === "watch" ? "enforce" : "watch" };
      const put = await fetch(`http://127.0.0.1:${p1}/api/policy`, {
        method: "PUT", headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
        body: JSON.stringify({ policy: changed, actor: "tester", reason: "test change" }),
      });
      assert.equal(put.status, 200);
      await s1.stop();
      assert.equal(warnings.length, 0, "no warning while the file matches");

      // Restart with the ORIGINAL file: it is ignored, and the server says so.
      const s2 = new WitnessServer(base(dir, starter));
      const p2 = (await s2.start()).port;
      const st = await status(p2);
      assert.equal(st.policyFileIgnored, true);
      assert.equal(st.policyVersion, 2);
      assert.equal(warnings.length, 1);
      assert.match(warnings[0]!, /policy file differs from the active policy/);
      assert.match(warnings[0]!, /PUT \/api\/policy/);
      await s2.stop();

      // Restart with a file that matches the active policy: quiet.
      warnings.length = 0;
      const s3 = new WitnessServer(base(dir, changed));
      const p3 = (await s3.start()).port;
      assert.equal((await status(p3)).policyFileIgnored, false);
      assert.equal(warnings.length, 0);
      await s3.stop();
    } finally {
      console.warn = realWarn;
    }
  });
});
