// Evidence bundles, strict timestamp-receipt checks in `witness verify`, and the research export.
// The fixtures are the real sample chain (49 entries) and its real DigiCert timestamp receipt.
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { canonical, hashEntry } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { looksLikeBundle, makeBundle, verifyBundle } from "./evidence-bundle.ts";
import { buildResearchExport } from "./research-export.ts";
import type { AnchorLine } from "./anchor-check.ts";

const repo = path.resolve(import.meta.dirname, "..");
const sample = (f: string) => fs.readFileSync(path.join(repo, "console/sample", f), "utf-8").trim().split("\n");
const entries = sample("evidence.jsonl").map((l) => JSON.parse(l) as SealedEntry);
const anchors = sample("anchors.jsonl").map((l) => JSON.parse(l) as AnchorLine);
const lines = (xs: readonly unknown[]) => xs.map((x) => JSON.stringify(x)).join("\n") + "\n";

/** Re-seal a chain after changing one entry, the way a forger with the whole file would. */
async function reseal(list: readonly SealedEntry[], at: number, change: (e: SealedEntry) => SealedEntry): Promise<SealedEntry[]> {
  const out: SealedEntry[] = [];
  let prev = at === 0 ? "genesis" : list[at - 1]!.seal.hash;
  for (let i = 0; i < list.length; i++) {
    const base = i === at ? change(list[i]!) : list[i]!;
    const { seal, ...content } = base;
    const prevHash = i === 0 ? list[0]!.seal.prevHash : prev;
    const hash = await hashEntry(content as never, seal.seq, prevHash);
    out.push({ ...(content as object), seal: { ...seal, prevHash, hash } } as SealedEntry);
    prev = hash;
  }
  return out;
}

describe("an evidence bundle holds the evidence and its receipts together", () => {
  it("verifies the console sample against the shared chain and receipt vector", async () => {
    const expected = JSON.parse(fs.readFileSync(path.join(repo, "docs/vectors/console-sample.json"), "utf8"));
    const b = makeBundle({ entries, anchors, product: "test" });
    assert.equal(b.manifest.entries, expected.chain.entries);
    assert.equal(b.manifest.lastSeq, expected.chain.lastSeq);
    assert.equal(b.manifest.anchors, 1);
    assert.equal(b.manifest.anchorsExpected, true);
    const v = await verifyBundle(JSON.parse(JSON.stringify(b)));
    assert.equal(v.ok, true, v.problems.join("; "));
    assert.deepEqual({
      entries: v.chain.totalEntries,
      firstSeq: v.chain.firstSeq,
      lastSeq: v.chain.lastSeq,
      firstHash: entries[0]!.seal.hash,
      lastHash: b.manifest.lastHash,
    }, expected.chain);
    assert.equal(v.anchors?.results.length, 1);
    assert.equal(v.anchors?.results[0]?.timestamp?.trusted, true, "the real timestamp is checked inside the bundle");
    assert.deepEqual({
      batchId: v.anchors?.results[0]?.batchId,
      merkleRoot: anchors[0]!.receipt.merkleRoot,
      unanchored: v.anchors?.unanchored,
    }, expected.receipt);
  });

  it("is recognised by its first bytes, and a plain evidence line is not", () => {
    assert.equal(looksLikeBundle(JSON.stringify(makeBundle({ entries, anchors }))), true);
    assert.equal(looksLikeBundle(lines(entries.slice(0, 2))), false);
  });

  it("catches an edited record", async () => {
    const edited = entries.map((e, i) => (i === 10 ? { ...e, summary: "something else entirely" } : e));
    const v = await verifyBundle(makeBundle({ entries: edited, anchors }));
    assert.equal(v.ok, false);
    assert.match(v.problems.join(" "), /chain is broken at entry 10/);
  });

  it("catches a cut-off ending, even when the manifest was rewritten to match", async () => {
    const v = await verifyBundle(makeBundle({ entries: entries.slice(0, 30), anchors }));
    assert.equal(v.ok, false);
    const text = v.problems.join(" ");
    assert.match(text, /ends at entry 29, but timestamp receipts cover entries up to 48/);
    assert.match(text, /cut off/);
  });

  it("catches a fully re-sealed copy: the chain still hangs together, the receipt does not match", async () => {
    const forged = await reseal(entries, 5, (e) => ({ ...e, summary: "rewritten after the fact" }));
    const chainOnly = await verifyBundle(makeBundle({ entries: forged, anchors: [] }));
    assert.equal(chainOnly.chain.ok, true, "the forger's chain is internally consistent");
    const v = await verifyBundle(makeBundle({ entries: forged, anchors }));
    assert.equal(v.ok, false);
    assert.match(v.problems.join(" "), /does not match the evidence/);
  });

  it("refuses a bundle whose receipts were taken out but whose manifest still expects them", async () => {
    const b = makeBundle({ entries, anchors });
    const stripped = { ...b, anchors: [] };
    const v = await verifyBundle(stripped);
    assert.equal(v.ok, false);
    assert.match(v.problems.join(" "), /receipts are missing from a bundle that was made with them/);
  });

  it("when receipts AND the manifest are both stripped, it still says there is nothing to rely on", async () => {
    const v = await verifyBundle(makeBundle({ entries, anchors: [] }));
    assert.equal(v.ok, true, "the chain is fine");
    assert.equal(v.anchors, null, "but there are no receipts, which the command line refuses by default");
  });

  it("refuses a manifest that disagrees with what is inside, and anything that is not a bundle", async () => {
    const b = makeBundle({ entries, anchors });
    const lying = { ...b, manifest: { ...b.manifest, entries: 60, lastHash: "0".repeat(64) } };
    const v = await verifyBundle(lying);
    assert.equal(v.ok, false);
    assert.match(v.problems.join(" "), /manifest says 60 entries but the bundle holds 49/);
    assert.match(v.problems.join(" "), /chain ends somewhere else/);
    assert.equal((await verifyBundle({ hello: "world" })).ok, false);
    assert.equal((await verifyBundle(null)).ok, false);
  });
});

describe("witness verify, export-bundle and research-export on the command line", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-bundle-"));
  const cli = (...args: string[]) => spawnSync(process.execPath, ["--experimental-strip-types", "src/cli.ts", ...args], { cwd: repo, encoding: "utf-8", timeout: 60_000 });
  const withAnchors = path.join(dir, "with");
  const without = path.join(dir, "without");
  const cut = path.join(dir, "cut");

  before(() => {
    for (const d of [withAnchors, without, cut]) fs.mkdirSync(d);
    fs.writeFileSync(path.join(withAnchors, "evidence.jsonl"), lines(entries));
    fs.writeFileSync(path.join(withAnchors, "anchors.jsonl"), lines(anchors));
    fs.writeFileSync(path.join(without, "evidence.jsonl"), lines(entries));
    fs.writeFileSync(path.join(cut, "evidence.jsonl"), lines(entries.slice(0, 30)));
    fs.writeFileSync(path.join(cut, "anchors.jsonl"), lines(anchors));
  });

  it("verify passes with receipts beside the evidence", () => {
    const r = cli("verify", path.join(withAnchors, "evidence.jsonl"));
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /CHAIN INTACT/);
    assert.match(r.stdout, /1 checked/);
  });

  it("verify FAILS, not just warns, when the receipts are missing", () => {
    const r = cli("verify", path.join(without, "evidence.jsonl"));
    assert.equal(r.status, 3, "a distinct exit code for missing receipts");
    assert.match(r.stderr, /NO TIMESTAMP RECEIPTS/);
    assert.match(r.stderr, /cannot show that the ending was cut off/);
    assert.match(r.stderr, /--chain-only/);
  });

  it("verify --chain-only is allowed, and says loudly that it proves less", () => {
    const r = cli("verify", path.join(without, "evidence.jsonl"), "--chain-only");
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /CHAIN ONLY/);
    assert.match(r.stdout, /cannot be ruled out/);
  });

  it("verify fails with a plain message when the ending was cut off", () => {
    const r = cli("verify", path.join(cut, "evidence.jsonl"));
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /cut off/);
  });

  it("export-bundle refuses to leave the receipts behind, unless told to", () => {
    const refused = cli("export-bundle", path.join(without, "evidence.jsonl"), "--out", path.join(dir, "nope.json"));
    assert.equal(refused.status, 3);
    assert.ok(!fs.existsSync(path.join(dir, "nope.json")));
    const bare = cli("export-bundle", path.join(without, "evidence.jsonl"), "--no-anchors", "--out", path.join(dir, "bare.json"));
    assert.equal(bare.status, 0, bare.stderr);
    const parsed = JSON.parse(fs.readFileSync(path.join(dir, "bare.json"), "utf-8"));
    assert.equal(parsed.manifest.anchorsExpected, false);
    assert.match(parsed.manifest.noAnchorsReason, /--no-anchors/);
    // And the bare bundle is held to the same rule when someone verifies it.
    assert.equal(cli("verify", path.join(dir, "bare.json")).status, 3);
    assert.equal(cli("verify", path.join(dir, "bare.json"), "--chain-only").status, 0);
  });

  it("export-bundle then verify: one file carries both, and a change to it is caught", () => {
    const out = path.join(dir, "bundle.json");
    const made = cli("export-bundle", path.join(withAnchors, "evidence.jsonl"), "--out", out);
    assert.equal(made.status, 0, made.stderr);
    assert.match(made.stdout, /Entries:\s+49/);
    assert.match(made.stdout, /Receipts:\s+1/);
    const ok = cli("verify", out);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /BUNDLE INTACT/);
    assert.match(ok.stdout, /1 checked from inside the bundle/);
    assert.match(ok.stdout, /genuine/);

    const b = JSON.parse(fs.readFileSync(out, "utf-8"));
    b.evidence[7].summary = "edited after sealing";
    const tampered = path.join(dir, "tampered-bundle.json");
    fs.writeFileSync(tampered, JSON.stringify(b));
    const bad = cli("verify", tampered);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /chain is broken at entry 7/);

    const stripped = { ...JSON.parse(fs.readFileSync(out, "utf-8")), anchors: [] };
    const strippedFile = path.join(dir, "stripped-bundle.json");
    fs.writeFileSync(strippedFile, JSON.stringify(stripped));
    const gone = cli("verify", strippedFile);
    assert.equal(gone.status, 1);
    assert.match(gone.stderr, /receipts are missing from a bundle that was made with them/);
  });

  it("research-export reports counts and verification, and leaks nothing private", () => {
    const out = path.join(dir, "research.json");
    const r = cli("research-export", path.join(withAnchors, "evidence.jsonl"), "--out", out);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const text = fs.readFileSync(out, "utf-8");
    const x = JSON.parse(text);
    assert.equal(x.schema, "pegbit-witness-research-export");
    assert.equal(x.totals.events, 49);
    assert.equal(x.verification.chainIntact, true);
    assert.equal(x.verification.mode, "chain-and-receipts");
    assert.equal(x.verification.receiptsAllMatch, true);
    assert.equal(x.verification.endingCutOff, false);
    assert.equal(x.actors.distinctSubjects, 3);
    assert.equal(x.totals.byOperation.model_request > 0, true);
    assert.equal(x.perDay.reduce((n: number, d: { events: number }) => n + d.events, 0), 49);
    // Nothing private: no names, no summaries, no paths, no content hashes, no times of day.
    for (const e of entries) {
      assert.ok(!text.includes(e.subjectId), `subject name ${e.subjectId} must not appear`);
      assert.ok(!text.includes(e.summary.slice(0, 30)), "no summary text");
      assert.ok(!text.includes(e.seal.hash.replace(/^0+/, "")) || e.seal.hash === x.chain.lastHash || e.seal.hash === x.chain.firstHash, "only the first and last chain hashes appear");
      if (e.actionMetadata?.toolName) assert.ok(!text.includes(e.actionMetadata.toolName), "no tool names");
      if (e.model) assert.ok(!text.includes(e.model), "no model names");
      assert.ok(!text.includes(e.at), "no exact times");
    }
    assert.ok(!text.includes(dir) && !text.includes("evidence.jsonl"), "no file names or paths");
  });

  it("research-export from a bundle, and it refuses to hide a broken chain", () => {
    const bundle = path.join(dir, "bundle.json");
    const fromBundle = cli("research-export", bundle, "--out", path.join(dir, "r2.json"));
    assert.equal(fromBundle.status, 0, fromBundle.stderr);
    const bad = cli("research-export", path.join(dir, "tampered-bundle.json"), "--out", path.join(dir, "r3.json"));
    assert.equal(bad.status, 1, "a chain that does not verify must not slip into a report");
    const x = JSON.parse(fs.readFileSync(path.join(dir, "r3.json"), "utf-8"));
    assert.equal(x.verification.chainIntact, false);
    assert.ok(x.verification.problems.length > 0);
    // Without receipts it stops, unless asked for chain-only, and then it says so in the file.
    assert.equal(cli("research-export", path.join(without, "evidence.jsonl")).status, 3);
    const co = cli("research-export", path.join(without, "evidence.jsonl"), "--chain-only", "--out", path.join(dir, "r4.json"));
    assert.equal(co.status, 0, co.stderr);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "r4.json"), "utf-8")).verification.mode, "chain-only");
  });

  it("buildResearchExport keeps odd event names out of the report", async () => {
    const odd = await reseal(entries, 3, (e) => ({ ...e, operation: "Secret Project Alpha / customer: Acme" }));
    const x = await buildResearchExport({ entries: odd, anchors: null });
    const names = Object.keys(x.totals.byOperation);
    assert.ok(names.includes("other"));
    assert.ok(!JSON.stringify(x).includes("Acme"));
  });
});

describe("exporting a bundle from the console server", () => {
  it("gives anyone who can open the console one verifiable file, refuses agent keys, and seals the export", async () => {
    const { WitnessServer } = await import("./server.ts");
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-export-"));
    const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
    const server = new WitnessServer({
      workspaces: [{ id: "acme", dataDir: path.join(root, "acme"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "auditor", key: "auditor-key-0123456789", name: "audit-desk" }, { role: "agent", key: "agent-key-0123456789ab" }] }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key-0123456789abcdef", log: () => {},
    });
    const base = `http://127.0.0.1:${(await server.start()).port}`;
    try {
      const get = (route: string, key: string) => fetch(base + route, { headers: { Authorization: `Bearer ${key}` } });
      assert.equal((await get("/api/export/bundle", "agent-key-0123456789ab")).status, 403, "an agent key cannot take the evidence");
      assert.equal((await fetch(`${base}/api/export/bundle`)).status, 401);
      const res = await get("/api/export/bundle", "auditor-key-0123456789");
      assert.equal(res.status, 200);
      assert.match(res.headers.get("content-disposition") ?? "", /^attachment; filename="witness-evidence-bundle-acme-.*\.json"$/);
      const bundle = JSON.parse(await res.text());
      assert.equal(bundle.format, "pegbit-witness-evidence-bundle");
      assert.equal(bundle.workspace, "acme");
      assert.ok(bundle.anchors.length >= 1, "the newest entries were covered by a receipt before export");
      const v = await verifyBundle(bundle);
      assert.equal(v.ok, true, v.problems.join("; "));
      // The export is on the record, and the copy itself shows it.
      assert.ok(bundle.evidence.some((e: SealedEntry) => e.operation === "evidence_exported" && /audit-desk exported the evidence as a bundle/.test(e.summary)));
    } finally { await server.stop(); }
  });
});
