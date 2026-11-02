#!/usr/bin/env node
/**
 * PegBit Witness — Enterprise CLI
 * 
 * Usage:
 *   witness serve --policy policy.json [--port 3001] [--proxy-port 8080 --upstream https://api.anthropic.com]
 *   witness proxy [--port 8080] [--upstream https://api.openai.com] [--store ./evidence.jsonl]
 *   witness verify <filePath>
 *   witness anchor <filePath> [--batchId batch_01]
 */

import path from "node:path";
import { anchorBatch, LocalMockTSA, verifyAnchorReceipt, type AnchorReceipt } from "./anchor.ts";
import { canonical, sha256 } from "./audit.ts";
import { FileAppendSink } from "./storage.ts";
import { WitnessProxy } from "./proxy.ts";
import { verifyEvidenceChain, verifyStreamingEvidenceFile } from "./verifier.ts";
import { generateComplianceReport } from "./report.ts";
import { WitnessWatcher } from "./watcher.ts";
import { WitnessServer, type WitnessPolicyFile, type WorkspaceConfig, type WorkspaceKey } from "./server.ts";
import { destinationsFromEnv } from "./alerts.ts";
import type { SealedEntry } from "./contract.ts";
import fs from "node:fs";
import readline from "node:readline";

async function loadEntriesFromFile(filePath: string): Promise<SealedEntry[]> {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${resolved}`);
  }

  const entries: SealedEntry[] = [];
  const fileStream = fs.createReadStream(resolved, { encoding: "utf-8" });
  const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

  for await (const line of rl) {
    if (line.trim()) {
      try {
        entries.push(JSON.parse(line));
      } catch {
        // ignore malformed
      }
    }
  }

  return entries;
}

/** Checks each timestamp receipt against the entries it covers, and that no receipt was removed or edited. */
async function verifyAnchorsFile(evidencePath: string, anchorsPath: string) {
  const entries = await loadEntriesFromFile(evidencePath);
  const bySeq = new Map(entries.map((e) => [e.seal.seq, e]));
  const anchors = fs.readFileSync(anchorsPath, "utf-8").split("\n").filter((l) => l.trim())
    .map((l) => JSON.parse(l) as { receipt: AnchorReceipt; prevRecordHash: string; recordHash: string; publicTsa: boolean });
  const results: { batchId: string; ok: boolean; reason?: string }[] = [];
  let prev = "genesis";
  for (const a of anchors) {
    const linkOk = a.prevRecordHash === prev && a.recordHash === (await sha256(canonical({ receipt: a.receipt, prevRecordHash: a.prevRecordHash, publicTsa: a.publicTsa })));
    const covered: SealedEntry[] = [];
    for (let s = a.receipt.firstSeq; s <= a.receipt.lastSeq; s++) { const e = bySeq.get(s); if (e) covered.push(e); }
    const check = linkOk ? await verifyAnchorReceipt(a.receipt, covered) : { ok: false, reason: "Receipt chain broken: a receipt was removed or edited" };
    results.push({ batchId: a.receipt.batchId, ...check });
    prev = a.recordHash;
  }
  const lastAnchored = anchors.length ? anchors[anchors.length - 1]!.receipt.lastSeq : -1;
  const lastSeq = entries.length ? entries[entries.length - 1]!.seal.seq : -1;
  return { results, unanchored: Math.max(0, lastSeq - lastAnchored) };
}

/**
 * Reads a multi-workspace config. Keys are never stored in the file: each
 * workspace names the environment variable that holds its key.
 */
function loadWorkspaces(file: string): WorkspaceConfig[] {
  const base = path.dirname(file);
  const raw = JSON.parse(fs.readFileSync(file, "utf-8")) as { workspaces?: Array<Record<string, unknown>> };
  if (!Array.isArray(raw.workspaces) || !raw.workspaces.length) throw new Error(`${file}: "workspaces" must be a non-empty list`);
  return raw.workspaces.map((w) => {
    const keyEnv = w.apiKeyEnv as string | undefined;
    if (w.apiKey) throw new Error(`Workspace ${String(w.id)}: put the key in an environment variable and name it in apiKeyEnv, not in the file`);
    if (keyEnv && !process.env[keyEnv]) throw new Error(`Workspace ${String(w.id)}: environment variable ${keyEnv} is not set`);
    const keys = (Array.isArray(w.keys) ? w.keys : []).map((k: Record<string, unknown>) => {
      if (k.key) throw new Error(`Workspace ${String(w.id)}: put each key in an environment variable and name it in keyEnv, not in the file`);
      const env = String(k.keyEnv ?? "");
      if (!env || !process.env[env]) throw new Error(`Workspace ${String(w.id)}: environment variable ${env || "(keyEnv missing)"} for the ${String(k.role)} key is not set`);
      return { role: k.role, key: process.env[env]!, ...(k.name ? { name: String(k.name) } : {}) } as WorkspaceKey;
    });
    const policy = typeof w.policy === "string" ? JSON.parse(fs.readFileSync(path.resolve(base, w.policy), "utf-8")) : w.policy;
    return {
      id: String(w.id),
      ...(w.name ? { name: String(w.name) } : {}),
      dataDir: path.resolve(base, String(w.dataDir ?? `./data/${String(w.id)}`)),
      policy: policy as WitnessPolicyFile,
      ...(keyEnv ? { apiKey: process.env[keyEnv]! } : {}),
      ...(keys.length ? { keys } : {}),
      ...(w.proxy ? { proxy: w.proxy as WorkspaceConfig["proxy"] } : {}),
      ...(Array.isArray(w.alerts) ? { alerts: w.alerts as WorkspaceConfig["alerts"] } : {}),
    } as WorkspaceConfig;
  });
}

/**
 * Single-workspace keys from the environment, one role each. Comma-separate
 * several keys for one role; add a name with name:key (e.g. "jane@bank.com:k3y…").
 */
function keysFromEnv(): WorkspaceKey[] {
  const roles = { WITNESS_AGENT_KEYS: "agent", WITNESS_AUDITOR_KEYS: "auditor", WITNESS_APPROVER_KEYS: "approver", WITNESS_OPERATOR_KEYS: "operator" } as const;
  const out: WorkspaceKey[] = [];
  for (const [env, role] of Object.entries(roles)) {
    for (const item of (process.env[env] ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
      const i = item.lastIndexOf(":");
      out.push(i > 0 ? { role, name: item.slice(0, i), key: item.slice(i + 1) } : { role, key: item });
    }
  }
  return out;
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h") {
    console.log(`
PegBit Witness™ CLI — Tamper-Evident Evidence and Control for Enterprise AI

COMMANDS:
  import <file>         Seal another AI product's audit export (JSON, JSON Lines or CSV) into the evidence
    --source <name>     Vendor name, e.g. chatgpt-enterprise or m365-copilot (required)
    --server <url>      Witness server (default: WITNESS_URL or http://127.0.0.1:3001); key from WITNESS_API_KEY
    --workspace <id>    Workspace to import into (default: the first the key opens)

  serve                 Run the Witness server: dashboard, tool gateway, model gateway, alerts, anchoring
    --policy <path>     Agent and tool policy JSON (required)
    --data <dir>        Evidence directory (default: ./data/witness)
    --port <number>     Dashboard and API port (default: 3001)
    --host <addr>       Interface to listen on (default: 127.0.0.1; 0.0.0.0 in containers)
    --proxy-port <n>    Also run the guarded, fail-closed model gateway on this port
    --upstream <url>    Model API behind the gateway (default: https://api.anthropic.com)
    --anchor-interval <s>  Seconds between public timestamp anchors (default: 60, 0 = off)
    --offline-tsa       Use the local mock timestamp authority (no internet)
    --no-auth           Allow listening beyond 127.0.0.1 with no access key (not recommended)
    Environment: WITNESS_API_KEY (require a key for write calls), WITNESS_SLACK_WEBHOOK,
    WITNESS_TEAMS_WEBHOOK, WITNESS_SPLUNK_HEC_URL + WITNESS_SPLUNK_HEC_TOKEN, WITNESS_SYSLOG
    (host:port[:tcp]), WITNESS_ALERT_WEBHOOK, WITNESS_ALERT_FILE,
    WITNESS_SECOND_OPINION=anthropic + ANTHROPIC_API_KEY (optional AI second opinion),
    WITNESS_AGENT_KEYS, WITNESS_AUDITOR_KEYS, WITNESS_APPROVER_KEYS, WITNESS_OPERATOR_KEYS
    (keys with one role each; "name:key", comma-separated)

  proxy                 Start the zero-code reverse proxy gateway
    --port <number>     Port to listen on (default: 8080)
    --upstream <url>    Upstream AI endpoint (default: https://api.openai.com)
    --store <path>      Storage path for append-only log (default: ./evidence.jsonl)

  verify <file>         Cryptographically audit an on-disk evidence chain file

  anchor <file>         Merkle-batch and anchor an evidence log to a Timestamp Authority
    --batch <id>        Identifier for the batch (default: batch_<timestamp>)

  export-report <file>  Generate a printable evidence report mapped to ISO 42001 and FRE 902(13)
    --out <path>        Output HTML path (default: ./data/demo/audit_report_<id>.html)
    --systemId <id>     AI System Identifier (default: extracted from log)
    --systemName <name> AI System Name (e.g. "Commercial Lending Agent")
    --owner <name>      Legal / Model Risk Owner (e.g. "Claire Vance, CRO")

  watch [dir]           Monitor a local folder for AI file changes and record into an evidence chain
    --store <path>      Storage path for evidence log (default: <dir>/.witness/evidence.jsonl)
    --agent <id>        Agent identity label (default: local_ai_developer)

EXAMPLES:
  witness serve --policy ./policy.json --proxy-port 8080 --upstream https://api.anthropic.com
  witness proxy --port 8080 --upstream https://api.openai.com --store ./data/audit.jsonl
  witness watch ./src --agent "gemini-developer"
  witness verify ./data/audit.jsonl
  witness anchor ./data/audit.jsonl --batch q4_fintech_01
  witness export-report ./data/demo/commercial_credit_evidence.jsonl --out ./reports/audit.html
`);
    process.exit(0);
  }

  if (command === "verify") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Error: Please provide a file path to verify (e.g., witness verify ./evidence.jsonl)");
      process.exit(1);
    }

    console.log(`\n[PegBit Witness] Auditing cryptographic evidence chain: ${filePath}...`);
    try {
      const report = await verifyStreamingEvidenceFile(filePath);
      // The chain alone cannot show a cut-off tail or a fully re-sealed copy; the timestamp receipts can.
      const anchorsIdx = args.indexOf("--anchors");
      const anchorsPath = anchorsIdx > 0 ? args[anchorsIdx + 1] : path.join(path.dirname(filePath), "anchors.jsonl");

      if (report.ok) {
        console.log(`\n\x1b[32m✔ CHAIN INTACT\x1b[0m`);
        console.log(`Total Blocks Checked: ${report.totalEntries}`);
        console.log(`Sequence Span:        ${report.firstSeq} to ${report.lastSeq}`);
        if (anchorsPath && fs.existsSync(anchorsPath)) {
          const anchors = await verifyAnchorsFile(filePath, anchorsPath);
          const failed = anchors.results.filter((r) => !r.ok);
          console.log(`Timestamp receipts:   ${anchors.results.length} checked from ${anchorsPath}`);
          console.log(`Not yet timestamped:  ${anchors.unanchored} entr${anchors.unanchored === 1 ? "y" : "ies"} at the end`);
          if (failed.length) {
            console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m: ${failed.length} timestamp receipt(s) do not match this file`);
            for (const f of failed.slice(0, 10)) console.error(`  ${f.batchId}: ${f.reason}`);
            console.error("");
            process.exit(1);
          }
          console.log(`Integrity Status:     Unaltered since sealing, and matches every timestamp receipt\n`);
        } else {
          console.log(`Integrity Status:     No entry edited, removed or reordered`);
          console.log(`\x1b[33m! No timestamp receipts checked\x1b[0m (pass --anchors <anchors.jsonl>). Without them a cut-off ending or a fully re-sealed copy cannot be ruled out.\n`);
        }
      } else {
        console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m`);
        console.error(`Broken at Block:      ${report.brokenAt}`);
        console.error(`Failure Reason:       ${report.failureReason}\n`);
        process.exit(1);
      }
    } catch (err) {
      console.error("Audit error:", err);
      process.exit(1);
    }
  } else if (command === "anchor") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Error: Please provide a file path to anchor (e.g., witness anchor ./evidence.jsonl)");
      process.exit(1);
    }

    const batchIdx = args.indexOf("--batch");
    const batchId = batchIdx !== -1 && args[batchIdx + 1] ? args[batchIdx + 1] : `batch_${Date.now()}`;

    try {
      console.log(`\n[PegBit Witness] Batching and anchoring ${filePath} [Batch ID: ${batchId}]...`);
      const entries = await loadEntriesFromFile(filePath);
      if (entries.length === 0) {
        console.error("Error: Cannot anchor an empty file.");
        process.exit(1);
      }

      const { batch, receipt } = await anchorBatch(batchId, entries, new LocalMockTSA());

      console.log(`\n\x1b[32m✔ BATCH ANCHORED SUCCESSFULLY\x1b[0m`);
      console.log(`Merkle Root:       ${receipt.merkleRoot}`);
      console.log(`Total Leaves:      ${receipt.leafCount}`);
      console.log(`Timestamp TSA:     ${receipt.tsaAuthority}`);
      console.log(`Anchored At:       ${receipt.anchoredAt}`);
      console.log(`Receipt Hash:      ${receipt.receiptHash}`);
      console.log(`Receipt Token:     ${receipt.timestampToken.substring(0, 32)}... [Base64 ASN.1]\n`);
    } catch (err) {
      console.error("Anchoring error:", err);
      process.exit(1);
    }
  } else if (command === "export-report" || command === "report") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Error: Please provide a file path to generate report from (e.g., witness export-report ./data/evidence.jsonl)");
      process.exit(1);
    }

    let outputPath: string | undefined;
    let systemId: string | undefined;
    let systemName: string | undefined;
    let legalOwner: string | undefined;

    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--out" && args[i + 1]) outputPath = args[i + 1]!;
      if (args[i] === "--systemId" && args[i + 1]) systemId = args[i + 1]!;
      if (args[i] === "--systemName" && args[i + 1]) systemName = args[i + 1]!;
      if (args[i] === "--owner" && args[i + 1]) legalOwner = args[i + 1]!;
    }

    try {
      console.log(`\n[PegBit Witness] Generating Statutory Compliance & Evidence Report for: ${filePath}...`);
      const { outputPath: finalPath, metrics } = await generateComplianceReport({
        logFilePath: filePath,
        outputPath,
        systemId,
        systemName,
        legalOwner,
      });

      console.log(`\n\x1b[32m✔ COMPLIANCE REPORT GENERATED SUCCESSFULLY\x1b[0m`);
      console.log(`Report Identifier: ${metrics.reportId}`);
      console.log(`Audited Blocks:    ${metrics.totalBlocks} (Sequence #${metrics.firstSeq} to #${metrics.lastSeq})`);
      console.log(`Chain Integrity:   ${metrics.unbroken ? "100% Continuous & Untampered" : "TAMPERED"}`);
      console.log(`RFC 6962 Root:     ${metrics.merkleRoot}`);
      console.log(`Public TSA Anchor: ${metrics.tsaName} (${metrics.tsaTimestamp})`);
      console.log(`File Output:       ${finalPath}`);
      console.log(`Viewer Link:       file:///${finalPath.replace(/\\/g, "/")}\n`);
    } catch (err) {
      console.error("Report generation error:", err);
      process.exit(1);
    }
  } else if (command === "watch") {
    const targetDir = args[1] ?? ".";
    let storePath: string | undefined;
    let agentId: string | undefined;

    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--store" && args[i + 1]) storePath = args[i + 1]!;
      if (args[i] === "--agent" && args[i + 1]) agentId = args[i + 1]!;
    }

    const resolvedDir = path.resolve(targetDir);
    const resolvedStore = storePath ? path.resolve(storePath) : path.join(resolvedDir, ".witness", "evidence.jsonl");

    console.log(`\n\x1b[36m╔══════════════════════════════════════════════════════════════════════════╗\x1b[0m`);
    console.log(`\x1b[36m║\x1b[0m   \x1b[1m\x1b[32mPEGBIT WITNESS™\x1b[0m — LOCAL FILESYSTEM SENTINEL & FLIGHT RECORDER       \x1b[36m║\x1b[0m`);
    console.log(`\x1b[36m╚══════════════════════════════════════════════════════════════════════════╝\x1b[0m\n`);
    console.log(`Monitoring Directory: \x1b[33m${resolvedDir}\x1b[0m`);
    console.log(`Evidence Chain Log:   \x1b[32m${resolvedStore}\x1b[0m`);
    console.log(`Agent Session Label:  \x1b[35m${agentId ?? "local_ai_developer"}\x1b[0m`);
    console.log(`\nPress Ctrl+C to stop.\n`);

    const watcher = new WitnessWatcher({
      targetDir: resolvedDir,
      evidencePath: resolvedStore,
      subjectId: agentId,
      onSealed: (entry, details) => {
        const time = new Date().toLocaleTimeString();
        const actionColor = details.action === "file_created" ? "\x1b[32m" : details.action === "file_modified" ? "\x1b[34m" : "\x1b[31m";
        console.log(`[${time}] \x1b[1m🔒 Sealed Block #${entry.seal.seq}\x1b[0m: ${actionColor}${details.action}\x1b[0m -> \x1b[33m${details.relativePath}\x1b[0m (+${details.linesAdded}, -${details.linesRemoved}) [Hash: \x1b[2m${entry.seal.hash.substring(0, 12)}...\x1b[0m]`);
      },
    });

    await watcher.start();
    console.log(`\x1b[32m✔ Sentinel Active:\x1b[0m Tracking ${watcher.getTrackedFileCount()} files. Awaiting AI mutations...`);

    // Keep process alive until interrupted
    await new Promise(() => {});
  } else if (command === "import") {
    const file = args[1];
    const opt = (name: string) => {
      const i = args.indexOf(`--${name}`);
      return i > 0 ? args[i + 1] : undefined;
    };
    const source = opt("source");
    if (!file || !source) {
      console.error("Usage: witness import <file.json|.jsonl|.csv> --source <vendor-name> [--server URL] [--workspace ID]");
      process.exit(1);
    }
    const { readRecords, importToWitness } = await import("./vendor-import.ts");
    const records = readRecords(path.resolve(file));
    console.log(`Importing ${records.length} record(s) from ${file} as "${source}"…`);
    const result = await importToWitness(records, {
      server: opt("server") ?? process.env.WITNESS_URL ?? "http://127.0.0.1:3001",
      source,
      apiKey: process.env.WITNESS_API_KEY,
      workspace: opt("workspace"),
      importedBy: opt("by") ?? process.env.USERNAME ?? process.env.USER ?? "cli",
      onProgress: (done, total) => process.stdout.write(`\r  ${done}/${total}`),
    });
    console.log(`\n\x1b[32m✔ Sealed ${result.imported} new record(s); ${result.duplicates} already imported.\x1b[0m`);
  } else if (command === "serve") {
    const opt = (name: string) => {
      const i = args.indexOf(`--${name}`);
      return i > 0 ? args[i + 1] : undefined;
    };
    const policyPath = opt("policy");
    const configPath = opt("config");
    if (!policyPath && !configPath) {
      console.error("witness serve needs --policy <policy JSON> or --config <workspaces JSON>. See examples/demo/policy.json and deploy/workspaces.example.json.");
      process.exit(1);
    }
    const proxyPort = opt("proxy-port");
    const dashboardDir = opt("dashboard") ?? (fs.existsSync(path.resolve("dist/index.html")) ? path.resolve("dist") : undefined);
    const port = Number(opt("port") ?? 3001);
    const workspaces = configPath ? loadWorkspaces(path.resolve(configPath)) : undefined;
    let secondOpinion: ReturnType<typeof import("./second-opinion.ts").anthropicSecondOpinion> | undefined;
    if (process.env.WITNESS_SECOND_OPINION === "anthropic") {
      if (!process.env.ANTHROPIC_API_KEY) {
        console.error("WITNESS_SECOND_OPINION=anthropic needs ANTHROPIC_API_KEY.");
        process.exit(1);
      }
      secondOpinion = (await import("./second-opinion.ts")).anthropicSecondOpinion();
    }

    const server = new WitnessServer({
      ...(workspaces
        ? { workspaces }
        : {
          dataDir: path.resolve(opt("data") ?? "./data/witness"),
          policy: JSON.parse(fs.readFileSync(path.resolve(policyPath!), "utf-8")) as WitnessPolicyFile,
          ...(proxyPort ? { proxy: { port: Number(proxyPort), upstream: opt("upstream") ?? "https://api.anthropic.com" } } : {}),
          alerts: destinationsFromEnv(),
          keys: keysFromEnv(),
        }),
      port,
      host: opt("host") ?? "127.0.0.1",
      anchorIntervalSec: Number(opt("anchor-interval") ?? 60),
      offlineTsa: args.includes("--offline-tsa"),
      allowNoAuth: args.includes("--no-auth"),
      secureCookies: args.includes("--secure-cookies") || process.env.WITNESS_SECURE_COOKIES === "1",
      trustProxy: args.includes("--trust-proxy") || process.env.WITNESS_TRUST_PROXY === "1",
      ...(process.env.WITNESS_API_KEY ? { apiKey: process.env.WITNESS_API_KEY } : {}),
      ...(secondOpinion ? { secondOpinion } : {}),
      ...(dashboardDir ? { dashboardDir } : {}),
      ...(process.env.WITNESS_DASHBOARD_URL ? { dashboardUrl: process.env.WITNESS_DASHBOARD_URL } : {}),
    });
    const started = await server.start();

    console.log(`
[1m[36mPegBit Witness server[0m`);
    console.log(`  Console & API:    http://${opt("host") ?? "127.0.0.1"}:${started.port}/console/`);
    for (const w of server.workspaces.values()) {
      console.log(`  Workspace:        ${w.id}${w.proxyPort ? `  (model gateway on port ${w.proxyPort})` : ""}  evidence ${w.evidencePath}`);
    }
    console.log(`  Admin API key:    ${process.env.WITNESS_API_KEY ? "required" : "NOT SET (set WITNESS_API_KEY outside local testing)"}`);
    console.log(`  AI second opinion: ${secondOpinion ? "on (untrusted content the local checks pass is sent to Anthropic)" : "off"}`);
    console.log(`  Alerts to:        ${server.alerts.names().join(", ") || "none configured"}
`);

    const shutdown = async () => {
      await server.anchorNow().catch(() => null);
      await server.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } else if (command === "proxy") {
    let port = 8080;
    let upstream = "https://api.openai.com";
    let storePath = "./evidence.jsonl";

    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--port" && args[i + 1]) port = parseInt(args[i + 1]!, 10);
      if (args[i] === "--upstream" && args[i + 1]) upstream = args[i + 1]!;
      if (args[i] === "--store" && args[i + 1]) storePath = args[i + 1]!;
    }

    console.log(`\n[PegBit Witness] Starting Reverse Proxy Gateway...`);
    console.log(`Listening on:   http://0.0.0.0:${port}`);
    console.log(`Forwarding to:  ${upstream}`);
    console.log(`Storage Sink:   ${path.resolve(storePath)}`);

    const sink = new FileAppendSink({ filePath: storePath });
    await sink.init();

    const proxy = new WitnessProxy({
      sink,
      upstreamBaseUrl: upstream,
      onSealed: (entry) => {
        console.log(`[Sealed Block #${entry.seal.seq}] ${entry.operation} -> ${entry.model} [${entry.outcome}] (hash: ${entry.seal.hash.substring(0, 12)}...)`);
      },
    });

    await proxy.listen(port);
    console.log(`\x1b[32m✔ Witness Proxy Gateway is online.\x1b[0m Ready to intercept AI calls.\n`);
  } else {
    console.error(`Unknown command '${command}'. Run 'witness --help' for usage.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
