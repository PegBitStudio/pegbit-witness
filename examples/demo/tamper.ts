/**
 * The cover-up: an insider with file access rewrites the evidence log to hide
 * the blocked attack, then Witness verification is run.
 *
 *   node --experimental-strip-types examples/demo/tamper.ts            # edit one entry
 *   node --experimental-strip-types examples/demo/tamper.ts --rebuild  # edit, then re-seal the whole chain
 *   node --experimental-strip-types examples/demo/tamper.ts --restore  # undo
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonical, GENESIS, hashEntry } from "../../src/audit.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const evidence = path.resolve(here, "../../data/live/evidence.jsonl");
const backup = `${evidence}.before-tamper`;
const C = { reset: "\x1b[0m", bold: "\x1b[1m", red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m", dim: "\x1b[2m" };

if (process.argv.includes("--restore")) {
  if (!fs.existsSync(backup)) throw new Error("No backup to restore.");
  fs.copyFileSync(backup, evidence);
  fs.rmSync(backup);
  console.log(`${C.green}Evidence restored to its original state.${C.reset}`);
} else {
  // The backup is the untouched original. Never overwrite it: a second run (say
  // --rebuild straight after a plain edit) starts again from the original, so
  // --restore always brings back the real evidence.
  if (!fs.existsSync(backup)) fs.copyFileSync(evidence, backup);
  const lines = fs.readFileSync(backup, "utf-8").split("\n");
  const i = lines.findIndex((l) => l.includes('"operation":"tool_call_blocked"'));
  if (i < 0) throw new Error("No blocked action in the log yet. Run the attack scenario first.");

  const entry = JSON.parse(lines[i]!);
  entry.operation = "tool_call_authorized";
  entry.outcome = "ok";
  entry.summary = entry.summary.replace(/^BLOCKED /, "").replace(/:.*$/, "");
  entry.security = { ...entry.security, decision: "allow", findings: [], riskScore: 0 };
  lines[i] = JSON.stringify(entry);

  const rebuild = process.argv.includes("--rebuild");
  if (rebuild) {
    // A capable insider recomputes every hash from the edit onwards, so the
    // chain is internally consistent again. Only the public anchors remain.
    let prevHash = i > 0 ? JSON.parse(lines[i - 1]!).seal.hash : GENESIS;
    for (let k = i; k < lines.length; k++) {
      if (!lines[k]!.trim()) continue;
      const { seal, ...content } = JSON.parse(lines[k]!);
      const hash = await hashEntry(content, seal.seq, prevHash);
      lines[k] = canonical({ ...content, seal: { ...seal, prevHash, hash } });
      prevHash = hash;
    }
  }
  fs.writeFileSync(evidence, lines.join("\n"));

  console.log(`\n${C.yellow}${C.bold}Insider edit:${C.reset} block #${entry.seal.seq} rewritten from "BLOCKED" to "allowed", findings deleted.`);
  console.log(rebuild
    ? `${C.dim}Every hash after it was recomputed, so the chain itself checks out.${C.reset}`
    : `${C.dim}The edited line still parses and looks normal.${C.reset}`);
}

const res = await fetch("http://127.0.0.1:3001/api/verify", {
  headers: process.env.WITNESS_API_KEY ? { Authorization: `Bearer ${process.env.WITNESS_API_KEY}` } : {},
}).catch(() => null);
if (!res) {
  console.log(`${C.dim}(Witness server not running; verify with the offline verifier instead.)${C.reset}`);
} else {
  const v = await res.json();
  if (v.ok) {
    console.log(`\n${C.green}${C.bold}✔ Verification passed:${C.reset} ${v.chain.totalEntries} entries, ${v.anchors.length} public timestamp anchor(s), all consistent.\n`);
  } else {
    console.log(`\n${C.red}${C.bold}✖ Witness verification FAILED${C.reset}`);
    if (!v.chain.ok) console.log(`  ${C.red}Chain:${C.reset} ${v.chain.failureReason ?? "broken"} (at entry ${v.chain.brokenAt})`);
    for (const a of v.anchors) if (!a.ok) console.log(`  ${C.red}Anchor ${a.batchId}:${C.reset} ${a.reason}`);
    console.log(`\n${C.yellow}The edit is detected and located. Restore with: npm run demo:tamper -- --restore${C.reset}\n`);
  }
}
