// Repeatable crash, tamper and fork tests for the evidence chain and its timestamp receipts.
//
//   node --experimental-strip-types bench/tamper-bench.ts [--runs 10] [--seed 1] [--out results.json]
//
// Every scenario runs --runs times with different random parameters (the seed makes a run repeatable). Each
// run is classified:
//   detected         the damage was caught by `witness verify` (or the chain refused to continue)
//   expected_limit   the damage is NOT detectable with the files given, and the docs say so (listed below)
//   FAILED           something that should have been caught or survived was not
// Results are written as JSON so they can be published as they are, failures included. The exit code is 1 if
// any run FAILED. Timestamps here are local development timestamps (no network); the scenarios that need a
// genuine third-party timestamp use the real DigiCert receipt that ships with the console sample.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hashEntry, record } from "../src/audit.ts";
import type { SealedEntry } from "../src/contract.ts";
import { FileAppendSink } from "../src/storage.ts";
import { anchorEvidenceFile } from "../src/anchor-file.ts";
import { verifyEvidenceChain, verifyStreamingEvidenceFile } from "../src/verifier.ts";
import { versionLabel } from "../src/version.ts";

const repo = path.resolve(import.meta.dirname, "..");
const argv = process.argv.slice(2);
const flag = (name: string, dflt: string) => { const i = argv.indexOf(`--${name}`); return i >= 0 && argv[i + 1] ? argv[i + 1]! : dflt; };
const RUNS = Math.max(1, Number(flag("runs", "10")));
const SEED = Number(flag("seed", "1"));
const OUT = flag("out", path.join(repo, "bench", "results", `tamper-bench-${new Date().toISOString().slice(0, 10)}.json`));

// A small seeded random generator, so a run can be repeated exactly.
let state = SEED >>> 0;
const rand = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const between = (lo: number, hi: number) => lo + Math.floor(rand() * (hi - lo + 1));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Outcome = "detected" | "expected_limit" | "FAILED";
interface Run { scenario: string; run: number; outcome: Outcome; params: Record<string, unknown>; note?: string }
const runs: Run[] = [];
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "witness-bench-"));
const cli = (...args: string[]) => spawnSync(process.execPath, ["--experimental-strip-types", path.join(repo, "src/cli.ts"), ...args], { cwd: repo, encoding: "utf-8", timeout: 120_000 });
const readLines = (f: string) => fs.readFileSync(f, "utf-8").split("\n").filter((l) => l.trim());
const writeLines = (f: string, lines: string[]) => fs.writeFileSync(f, lines.join("\n") + "\n");

async function makeChain(file: string, n: number) {
  const sink = new FileAppendSink({ filePath: file });
  for (let i = 0; i < n; i++) await record(sink, { traceId: `t-${i}`, at: new Date(Date.UTC(2026, 10, 1, 0, 0, i)).toISOString(), subjectId: "bench", tenantId: "bench", operation: "tool_call_authorized", summary: `entry ${i}`, outcome: "ok" });
}

/** Re-seal a chain from entry `from` onward after `change` altered one entry, the way a forger who holds the file would. */
async function reseal(list: SealedEntry[], from: number, change: (e: SealedEntry) => SealedEntry): Promise<SealedEntry[]> {
  const out: SealedEntry[] = [];
  let prev = from === 0 ? list[0]!.seal.prevHash : list[from - 1]!.seal.hash;
  for (let i = 0; i < list.length; i++) {
    if (i < from) { out.push(list[i]!); continue; }
    const base = i === from ? change(list[i]!) : list[i]!;
    const { seal, ...content } = base;
    const hash = await hashEntry(content as never, seal.seq, prev);
    out.push({ ...(content as object), seal: { ...seal, prevHash: prev, hash } } as SealedEntry);
    prev = hash;
  }
  return out;
}
const parse = (f: string) => readLines(f).map((l) => JSON.parse(l) as SealedEntry);
const toLines = (xs: readonly unknown[]) => xs.map((x) => JSON.stringify(x));
const add = (r: Run) => { runs.push(r); process.stdout.write(r.outcome === "FAILED" ? "F" : r.outcome === "expected_limit" ? "L" : "."); };
const verdict = (detected: boolean, expectedToBeDetected: boolean): Outcome => (detected ? "detected" : expectedToBeDetected ? "FAILED" : "expected_limit");

// ── 1. A crash in the middle of a write ─────────────────────────────────────
async function crash(run: number) {
  const dir = tmp();
  const file = path.join(dir, "evidence.jsonl");
  // The writer takes a moment to start. Wait for its first acknowledged entry, then kill it after a random
  // time, so the kill lands while it is busy writing.
  const killAfter = between(5, 400);
  const child = spawn(process.execPath, ["--experimental-strip-types", path.join(repo, "bench/writer-child.ts"), file], { stdio: ["ignore", "pipe", "inherit"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d.toString(); });
  const started = Date.now();
  while (!out.includes("\n") && Date.now() - started < 15_000) await sleep(5);
  await sleep(killAfter);
  child.kill("SIGKILL");
  await new Promise((r) => child.on("close", r));
  const acked = out.split("\n").filter((l) => /^ACK \d+$/.test(l)).map((l) => Number(l.slice(4)));
  const lastAcked = acked.length ? Math.max(...acked) : -1;

  const raw = fs.existsSync(file) ? fs.readFileSync(file, "utf-8") : "";
  const tornTail = raw.length > 0 && !raw.endsWith("\n");
  const entries: SealedEntry[] = [];
  for (const l of raw.split("\n")) { if (!l.trim()) continue; try { entries.push(JSON.parse(l)); } catch { /* torn */ } }
  const lastInFile = entries.length ? entries[entries.length - 1]!.seal.seq : -1;
  const chain = await verifyEvidenceChain(entries);
  const streaming = fs.existsSync(file) ? await verifyStreamingEvidenceFile(file) : { ok: true };

  // Restart: a new writer must recover from a torn tail and carry on without breaking the chain.
  const sink = new FileAppendSink({ filePath: file });
  const next = await record(sink, { traceId: "after-crash", at: new Date().toISOString(), subjectId: "bench", tenantId: "bench", operation: "file_modified", summary: "after the crash", outcome: "ok" });
  const after = await verifyStreamingEvidenceFile(file);

  const problems: string[] = [];
  if (lastAcked > lastInFile) problems.push(`entry ${lastAcked} was acknowledged but is not in the file (last in file ${lastInFile})`);
  if (!chain.ok) problems.push(`the chain does not verify after the crash (${chain.failureReason})`);
  if (!after.ok) problems.push(`the chain does not verify after restart and one more write (${after.failureReason})`);
  if (next.seal.seq !== lastInFile + 1) problems.push(`the next entry after restart is ${next.seal.seq}, not ${lastInFile + 1}`);
  add({ scenario: "crash_sigkill", run, outcome: problems.length ? "FAILED" : "detected", params: { killAfterMs: killAfter, acknowledged: acked.length, entriesInFile: entries.length, tornTail, verifyFlagsTornTail: !streaming.ok }, ...(problems.length ? { note: problems.join("; ") } : tornTail ? { note: "torn last line recovered on restart" } : {}) });
}

// ── 2. Truncation ───────────────────────────────────────────────────────────
async function truncation(run: number) {
  const dir = tmp();
  const file = path.join(dir, "evidence.jsonl");
  const n = between(30, 60);
  await makeChain(file, n);
  const anchoredTo = between(Math.floor(n / 2), n - 6); // receipts cover 0..anchoredTo
  const head = toLines(parse(file).slice(0, anchoredTo + 1));
  const all = readLines(file);
  writeLines(file, head);
  await anchorEvidenceFile({ evidencePath: file, offline: true });
  writeLines(file, all); // the chain grows past the receipt

  // (a) cut into the receipt's range: the file ends before the receipt does.
  const cutInto = between(Math.max(1, Math.floor(anchoredTo / 2)), anchoredTo - 1);
  const cutA = path.join(dir, "a"); fs.mkdirSync(cutA);
  writeLines(path.join(cutA, "evidence.jsonl"), all.slice(0, cutInto + 1));
  fs.copyFileSync(path.join(dir, "anchors.jsonl"), path.join(cutA, "anchors.jsonl"));
  const a = cli("verify", path.join(cutA, "evidence.jsonl"));
  add({ scenario: "truncation_inside_receipts", run, outcome: verdict(a.status === 1, true), params: { entries: n, receiptsCover: anchoredTo, cutAt: cutInto, exitCode: a.status } });

  // (b) cut only entries no receipt covers yet: cannot be seen from the files alone.
  const cutB = path.join(dir, "b"); fs.mkdirSync(cutB);
  const keep = between(anchoredTo + 1, n - 2);
  writeLines(path.join(cutB, "evidence.jsonl"), all.slice(0, keep + 1));
  fs.copyFileSync(path.join(dir, "anchors.jsonl"), path.join(cutB, "anchors.jsonl"));
  const b = cli("verify", path.join(cutB, "evidence.jsonl"));
  add({ scenario: "truncation_after_last_receipt", run, outcome: verdict(b.status !== 0, false), params: { entries: n, receiptsCover: anchoredTo, keptUpTo: keep, exitCode: b.status }, note: "entries newer than the last timestamp receipt can be cut off without a trace in the files; off-server receipt copies and a shorter timestamp interval narrow this" });
}

// ── 3. Re-ordering and 4. editing ───────────────────────────────────────────
async function reorderAndEdit(run: number) {
  const dir = tmp();
  const file = path.join(dir, "evidence.jsonl");
  const n = between(20, 50);
  await makeChain(file, n);
  const lines = readLines(file);
  const i = between(1, n - 3);
  const swapped = [...lines];
  [swapped[i], swapped[i + 1]] = [swapped[i + 1]!, swapped[i]!];
  const sw = path.join(dir, "swapped.jsonl");
  writeLines(sw, swapped);
  const r1 = cli("verify", sw, "--chain-only");
  add({ scenario: "reorder_two_entries", run, outcome: verdict(r1.status === 1, true), params: { entries: n, swappedAt: i, exitCode: r1.status } });

  const edited = [...lines];
  const j = between(0, n - 1);
  const e = JSON.parse(edited[j]!);
  e.summary = "changed after sealing";
  edited[j] = JSON.stringify(e);
  const ed = path.join(dir, "edited.jsonl");
  writeLines(ed, edited);
  const r2 = cli("verify", ed, "--chain-only");
  add({ scenario: "edit_one_entry", run, outcome: verdict(r2.status === 1, true), params: { entries: n, editedAt: j, exitCode: r2.status } });
}

// ── 5. A forger who holds the whole file ────────────────────────────────────
const sampleDir = path.join(repo, "console/sample");
async function resealWithReceipts(run: number) {
  const entries = readLines(path.join(sampleDir, "evidence.jsonl")).map((l) => JSON.parse(l) as SealedEntry);
  const at = between(1, entries.length - 2);
  const forged = await reseal(entries, at, (e) => ({ ...e, summary: "rewritten after the fact" }));
  const dir = tmp();
  // (a) the real DigiCert receipt stays: the forgery cannot make it match.
  writeLines(path.join(dir, "evidence.jsonl"), toLines(forged));
  fs.copyFileSync(path.join(sampleDir, "anchors.jsonl"), path.join(dir, "anchors.jsonl"));
  const chainOk = (await verifyEvidenceChain(forged)).ok;
  const a = cli("verify", path.join(dir, "evidence.jsonl"));
  add({ scenario: "reseal_chain_genuine_receipt", run, outcome: verdict(chainOk && a.status === 1, true), params: { resealedFrom: at, chainStillConsistent: chainOk, exitCode: a.status } });

  // (b) the forger re-timestamps with a local development timestamp: it verifies, but only as a development stamp.
  const dir2 = tmp();
  writeLines(path.join(dir2, "evidence.jsonl"), toLines(forged));
  await anchorEvidenceFile({ evidencePath: path.join(dir2, "evidence.jsonl"), offline: true });
  const b = cli("verify", path.join(dir2, "evidence.jsonl"));
  const flaggedDev = /development timestamp/i.test(b.stdout);
  add({ scenario: "reseal_and_retimestamp_locally", run, outcome: flaggedDev ? "detected" : "FAILED", params: { exitCode: b.status, flaggedAsDevelopmentTimestamp: flaggedDev }, note: "passes the arithmetic but is flagged as unsigned; only a genuine time authority or off-server copies make this attack visible" });
}

// ── 6. A forked copy ────────────────────────────────────────────────────────
async function fork(run: number) {
  const dir = tmp();
  const file = path.join(dir, "evidence.jsonl");
  const n = between(30, 50);
  await makeChain(file, n);
  const all = parse(file);
  const anchoredTo = between(10, n - 10);
  writeLines(file, toLines(all.slice(0, anchoredTo + 1)));
  await anchorEvidenceFile({ evidencePath: file, offline: true });
  const anchorsText = fs.readFileSync(path.join(dir, "anchors.jsonl"), "utf-8");

  // (a) the fork leaves the same history up to before the last receipt, then rewrites it.
  const forkAtBefore = between(2, anchoredTo - 1);
  const forkedA = await reseal(all, forkAtBefore, (e) => ({ ...e, summary: "the other branch" }));
  const da = path.join(dir, "fa"); fs.mkdirSync(da);
  writeLines(path.join(da, "evidence.jsonl"), toLines(forkedA));
  fs.writeFileSync(path.join(da, "anchors.jsonl"), anchorsText);
  const ra = cli("verify", path.join(da, "evidence.jsonl"));
  add({ scenario: "fork_before_last_receipt", run, outcome: verdict(ra.status === 1, true), params: { entries: n, receiptsCover: anchoredTo, forkAt: forkAtBefore, exitCode: ra.status } });

  // (b) the fork happens after the last receipt: both branches verify on their own.
  const forkAtAfter = between(anchoredTo + 1, n - 2);
  const forkedB = await reseal(all, forkAtAfter, (e) => ({ ...e, summary: "the other branch" }));
  const db = path.join(dir, "fb"); fs.mkdirSync(db);
  writeLines(path.join(db, "evidence.jsonl"), toLines(forkedB));
  fs.writeFileSync(path.join(db, "anchors.jsonl"), anchorsText);
  const rb = cli("verify", path.join(db, "evidence.jsonl"));
  add({ scenario: "fork_after_last_receipt", run, outcome: verdict(rb.status !== 0, false), params: { entries: n, receiptsCover: anchoredTo, forkAt: forkAtAfter, exitCode: rb.status }, note: "two histories that agree up to the last receipt cannot be told apart from the files; this is what consistency proofs and a second witness are for" });
}

// ── 7. A partial compromise of the host ─────────────────────────────────────
async function hostCompromise(run: number) {
  const dir = tmp();
  const file = path.join(dir, "evidence.jsonl");
  const n = between(30, 50);
  await makeChain(file, n);
  await anchorEvidenceFile({ evidencePath: file, offline: true });
  const all = parse(file);

  // (a) the attacker rewrites the evidence and deletes the receipts.
  const da = path.join(dir, "a"); fs.mkdirSync(da);
  writeLines(path.join(da, "evidence.jsonl"), toLines(await reseal(all, between(1, n - 2), (e) => ({ ...e, summary: "rewritten" }))));
  const ra = cli("verify", path.join(da, "evidence.jsonl"));
  add({ scenario: "host_rewrite_and_delete_receipts", run, outcome: verdict(ra.status === 3, true), params: { entries: n, exitCode: ra.status } });

  // (b) the attacker cuts the evidence AND the receipts together, consistently.
  const db = path.join(dir, "b"); fs.mkdirSync(db);
  const keep = between(5, n - 10);
  writeLines(path.join(db, "evidence.jsonl"), toLines(all.slice(0, keep + 1)));
  await anchorEvidenceFile({ evidencePath: path.join(db, "evidence.jsonl"), offline: true });
  const rb = cli("verify", path.join(db, "evidence.jsonl"));
  add({ scenario: "host_consistent_cut_of_evidence_and_receipts", run, outcome: verdict(rb.status !== 0, false), params: { entries: n, keptUpTo: keep, exitCode: rb.status }, note: "invisible from the host's own files; only receipt copies kept off the server (witness verify --copies) expose it" });
}

const scenarios: [string, (run: number) => Promise<void>][] = [
  ["crash", crash], ["truncation", truncation], ["reorder and edit", reorderAndEdit],
  ["re-sealed forgery", resealWithReceipts], ["fork", fork], ["host compromise", hostCompromise],
];
process.stdout.write(`PegBit Witness tamper bench: ${RUNS} runs per scenario, seed ${SEED}\n`);
for (const [name, fn] of scenarios) {
  process.stdout.write(`${name.padEnd(18)} `);
  for (let r = 1; r <= RUNS; r++) {
    try { await fn(r); } catch (err) { add({ scenario: `${name} (error)`, run: r, outcome: "FAILED", params: {}, note: err instanceof Error ? err.message : String(err) }); }
  }
  process.stdout.write("\n");
}

const summary: Record<string, { runs: number; detected: number; expected_limit: number; FAILED: number }> = {};
for (const r of runs) {
  const s = (summary[r.scenario] ??= { runs: 0, detected: 0, expected_limit: 0, FAILED: 0 });
  s.runs++; s[r.outcome]++;
}
const failed = runs.filter((r) => r.outcome === "FAILED");
const report = {
  schema: "pegbit-witness-tamper-bench", version: 1, generatedAt: new Date().toISOString(),
  environment: { product: versionLabel(), node: process.version, platform: `${process.platform} ${process.arch}`, runsPerScenario: RUNS, seed: SEED },
  notes: [
    "Crash tests use SIGKILL, which kills the process but leaves the operating system's cache intact. They do not test power loss.",
    "Timestamps here are local development timestamps (no network); two scenarios use the real DigiCert receipt shipped with the console sample.",
    "expected_limit means the damage cannot be seen from the files given. It is listed so it is never mistaken for a pass.",
  ],
  summary,
  totals: { runs: runs.length, detected: runs.filter((r) => r.outcome === "detected").length, expected_limit: runs.filter((r) => r.outcome === "expected_limit").length, FAILED: failed.length },
  runs,
};
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(report, null, 2) + "\n");
console.log(`\n${report.totals.runs} runs: ${report.totals.detected} detected, ${report.totals.expected_limit} expected limits, ${report.totals.FAILED} FAILED`);
console.log(`Results: ${OUT}`);
for (const f of failed.slice(0, 10)) console.log(`  FAILED ${f.scenario} run ${f.run}: ${f.note ?? ""}`);
process.exit(failed.length ? 1 : 0);
