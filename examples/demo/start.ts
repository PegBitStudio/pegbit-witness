/**
 * Starts the Witness demo stack:
 *   - Witness server (dashboard feed, tool gateway, kill switch, auto-anchoring) on :3001
 *   - Witness model gateway (guarded, fail-closed proxy) on :8080
 *   - Upstream model: real Claude when ANTHROPIC_API_KEY is set (or --claude),
 *     otherwise a scripted vulnerable model on :8090
 *
 *   node --experimental-strip-types examples/demo/start.ts [--claude|--scripted] [--fresh] [--offline-tsa]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { destinationsFromEnv } from "../../src/alerts.ts";
import { WitnessServer, type WitnessPolicyFile } from "../../src/server.ts";
import { startScriptedModel } from "./scripted-model.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const useClaude = args.includes("--claude") || (!args.includes("--scripted") && !!process.env.ANTHROPIC_API_KEY);
const dataDir = path.resolve(here, "../../data/live");

if (args.includes("--fresh") && fs.existsSync(dataDir)) {
  const archive = `${dataDir}_${new Date().toISOString().replace(/[:.]/g, "-")}`;
  fs.renameSync(dataDir, archive);
  console.log(`Archived previous evidence to ${archive}`);
}
fs.rmSync(path.join(here, "workspace", "outbox"), { recursive: true, force: true });

const policy = JSON.parse(fs.readFileSync(path.join(here, "policy.json"), "utf-8")) as WitnessPolicyFile;

let upstream = "https://api.anthropic.com";
if (!useClaude) {
  await startScriptedModel(8090);
  upstream = "http://127.0.0.1:8090";
}

const server = new WitnessServer({
  dataDir,
  policy,
  port: 3001,
  proxy: { port: 8080, upstream },
  anchorIntervalSec: Number(process.env.WITNESS_ANCHOR_INTERVAL ?? 30),
  offlineTsa: args.includes("--offline-tsa"),
  // Always to a local file; Slack, Teams, Splunk, syslog and webhooks when set in .env.local.
  alerts: [{ type: "file", path: path.join(dataDir, "alerts.jsonl") }, ...destinationsFromEnv()],
  dashboardUrl: "http://localhost:3001",
  dashboardDir: path.resolve(here, "../../dist"),
  // Set WITNESS_API_KEY in .env.local to demo the sign-in screen and a keyed gateway.
  ...(process.env.WITNESS_API_KEY ? { apiKey: process.env.WITNESS_API_KEY } : {}),
  log: (l) => console.log(`\x1b[2m${l}\x1b[0m`),
});
await server.start();

console.log(`
\x1b[1m\x1b[36mPegBit Witness — live demo stack\x1b[0m
  Console:          http://localhost:3001${process.env.WITNESS_API_KEY ? "  (sign in with WITNESS_API_KEY)" : "  (open: set WITNESS_API_KEY in .env.local to require sign-in)"}
  Model gateway:    http://127.0.0.1:8080  (fail-closed, guarded)
  Upstream model:   ${useClaude ? "Claude (api.anthropic.com)" : "scripted vulnerable model (offline)"}
  Evidence:         ${server.evidencePath}
  Anchoring:        every ${process.env.WITNESS_ANCHOR_INTERVAL ?? 30}s → ${args.includes("--offline-tsa") ? "local mock TSA" : "DigiCert public TSA"}
  Alerts to:        ${server.alerts.names().join(", ")}  (test: curl -X POST localhost:3001/api/alerts/test)

  Run the agent in another terminal:
    npm run demo:agent -- normal
    npm run demo:agent -- review
    npm run demo:agent -- attack
    npm run demo:agent -- rogue    (scripted model only)
`);

process.on("SIGINT", async () => {
  console.log("\nAnchoring remaining entries before shutdown…");
  await server.anchorNow().catch(() => null);
  await server.stop();
  process.exit(0);
});
