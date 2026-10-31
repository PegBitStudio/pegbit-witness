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
import { anchorBatch, LocalMockTSA } from "./anchor.ts";
import { FileAppendSink } from "./storage.ts";
import { WitnessProxy } from "./proxy.ts";
import { verifyEvidenceChain, verifyStreamingEvidenceFile } from "./verifier.ts";
import { generateComplianceReport } from "./report.ts";
import { WitnessWatcher } from "./watcher.ts";
import { WitnessServer, type WitnessPolicyFile } from "./server.ts";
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

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h") {
    console.log(`
PegBit Witness™ CLI — Enterprise Cryptographic Evidence & Non-Repudiation

COMMANDS:
  serve                 Run the Witness server: dashboard, tool gateway, model gateway, alerts, anchoring
    --policy <path>     Agent and tool policy JSON (required)
    --data <dir>        Evidence directory (default: ./data/witness)
    --port <number>     Dashboard and API port (default: 3001)
    --host <addr>       Interface to listen on (default: 127.0.0.1; 0.0.0.0 in containers)
    --proxy-port <n>    Also run the guarded, fail-closed model gateway on this port
    --upstream <url>    Model API behind the gateway (default: https://api.anthropic.com)
    --anchor-interval <s>  Seconds between public timestamp anchors (default: 60, 0 = off)
    --offline-tsa       Use the local mock timestamp authority (no internet)
    Environment: WITNESS_API_KEY (require a key for write calls), WITNESS_SLACK_WEBHOOK,
    WITNESS_TEAMS_WEBHOOK, WITNESS_SPLUNK_HEC_URL + WITNESS_SPLUNK_HEC_TOKEN, WITNESS_SYSLOG
    (host:port[:tcp]), WITNESS_ALERT_WEBHOOK, WITNESS_ALERT_FILE

  proxy                 Start the zero-code reverse proxy gateway
    --port <number>     Port to listen on (default: 8080)
    --upstream <url>    Upstream AI endpoint (default: https://api.openai.com)
    --store <path>      Storage path for append-only log (default: ./evidence.jsonl)

  verify <file>         Cryptographically audit an on-disk evidence chain file

  anchor <file>         Merkle-batch and anchor an evidence log to a Timestamp Authority
    --batch <id>        Identifier for the batch (default: batch_<timestamp>)

  export-report <file>  Generate a printable ISO 42001 & FRE 902(13) evidence report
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

      if (report.ok) {
        console.log(`\n\x1b[32m✔ VERIFICATION SUCCESSFUL\x1b[0m`);
        console.log(`Total Blocks Checked: ${report.totalEntries}`);
        console.log(`Sequence Span:        ${report.firstSeq} to ${report.lastSeq}`);
        console.log(`Integrity Status:     100% Continuous, Unaltered & Unbroken\n`);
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
  } else if (command === "serve") {
    const opt = (name: string) => {
      const i = args.indexOf(`--${name}`);
      return i > 0 ? args[i + 1] : undefined;
    };
    const policyPath = opt("policy");
    if (!policyPath) {
      console.error("witness serve needs --policy <path to policy JSON>. See examples/demo/policy.json.");
      process.exit(1);
    }
    const policy = JSON.parse(fs.readFileSync(path.resolve(policyPath), "utf-8")) as WitnessPolicyFile;
    const proxyPort = opt("proxy-port");
    const dashboardDir = opt("dashboard") ?? (fs.existsSync(path.resolve("dist/index.html")) ? path.resolve("dist") : undefined);
    const port = Number(opt("port") ?? 3001);

    const server = new WitnessServer({
      dataDir: path.resolve(opt("data") ?? "./data/witness"),
      policy,
      port,
      host: opt("host") ?? "127.0.0.1",
      ...(proxyPort ? { proxy: { port: Number(proxyPort), upstream: opt("upstream") ?? "https://api.anthropic.com" } } : {}),
      anchorIntervalSec: Number(opt("anchor-interval") ?? 60),
      offlineTsa: args.includes("--offline-tsa"),
      ...(process.env.WITNESS_API_KEY ? { apiKey: process.env.WITNESS_API_KEY } : {}),
      alerts: destinationsFromEnv(),
      ...(dashboardDir ? { dashboardDir } : {}),
      ...(process.env.WITNESS_DASHBOARD_URL ? { dashboardUrl: process.env.WITNESS_DASHBOARD_URL } : {}),
    });
    const started = await server.start();

    console.log(`
[1m[36mPegBit Witness server[0m`);
    console.log(`  Dashboard & API:  http://${opt("host") ?? "127.0.0.1"}:${started.port}${dashboardDir ? "" : "  (no dashboard build found; run npm run build)"}`);
    if (started.proxyPort) console.log(`  Model gateway:    port ${started.proxyPort} → ${opt("upstream") ?? "https://api.anthropic.com"} (fail-closed, guarded)`);
    console.log(`  Evidence:         ${server.evidencePath}`);
    console.log(`  Write API key:    ${process.env.WITNESS_API_KEY ? "required" : "NOT SET (set WITNESS_API_KEY outside local testing)"}`);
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
