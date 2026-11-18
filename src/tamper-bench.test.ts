// The tamper and crash bench must itself work: one quick pass, no unexpected failures, and an honest results file.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const repo = path.resolve(import.meta.dirname, "..");

describe("tamper and crash bench", () => {
  it("runs every scenario, finds no failures, and lists the limits it cannot see", () => {
    const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "witness-benchtest-")), "results.json");
    const r = spawnSync(process.execPath, ["--experimental-strip-types", "bench/tamper-bench.ts", "--runs", "1", "--seed", "7", "--out", out], { cwd: repo, encoding: "utf-8", timeout: 240_000 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const x = JSON.parse(fs.readFileSync(out, "utf-8"));
    assert.equal(x.schema, "pegbit-witness-tamper-bench");
    assert.equal(x.totals.FAILED, 0);
    const names = Object.keys(x.summary);
    for (const s of ["crash_sigkill", "truncation_inside_receipts", "reorder_two_entries", "edit_one_entry", "reseal_chain_genuine_receipt", "fork_before_last_receipt", "host_rewrite_and_delete_receipts"]) {
      assert.ok(names.includes(s), `scenario ${s} ran`);
      assert.equal(x.summary[s].detected, 1, `${s} was detected`);
    }
    // The limits are reported as limits, never as passes.
    for (const s of ["truncation_after_last_receipt", "fork_after_last_receipt", "host_consistent_cut_of_evidence_and_receipts"]) {
      assert.equal(x.summary[s].expected_limit, 1, `${s} is reported as an expected limit`);
      assert.equal(x.summary[s].detected, 0);
    }
    assert.ok(x.notes.some((n: string) => /power loss/.test(n)), "says what it does not test");
  });
});
