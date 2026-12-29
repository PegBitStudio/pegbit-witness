#!/usr/bin/env node
/**
 * PegBit Witness — CLI
 * 
 * Usage:
 *   witness serve --policy policy.json [--port 3001] [--proxy-port 8080 --upstream https://api.anthropic.com]
 *   witness proxy [--port 8080] [--upstream https://api.openai.com] [--store ./evidence.jsonl]
 *   witness verify <filePath>
 *   witness anchor <filePath> [--anchors <file>] [--tsa <url>] [--offline]
 */

import path from "node:path";
import { anchorBatch, LocalMockTSA, verifyAnchorReceipt, type AnchorReceipt } from "./anchor.ts";
import { canonical, sha256 } from "./audit.ts";
import { FileAppendSink } from "./storage.ts";
import { WitnessProxy } from "./proxy.ts";
import { parseAgentKeyName } from "./workspace.ts";
import { verifyEvidenceChain, verifyStreamingEvidenceFile } from "./verifier.ts";
import { generateComplianceReport } from "./report.ts";
import { WitnessWatcher } from "./watcher.ts";
import { WitnessServer, type WitnessPolicyFile, type WorkspaceConfig, type WorkspaceKey } from "./server.ts";
import { destinationsFromEnv } from "./alerts.ts";
import { mailConfigProblem, mailFromEnv, sendMail } from "./mail.ts";
import type { SealedEntry } from "./contract.ts";
import { versionLabel, WITNESS_VERSION } from "./version.ts";
import { buildDeployment, generateKeys, starterIds } from "./init.ts";
import { STARTERS } from "./starters.ts";
import { buildNotice } from "./upgrade-notice.ts";
import { fileURLToPath } from "node:url";
import { readReceiptCopies, type ReceiptCopyConfig } from "./receipt-copies.ts";
import { cutOffMessage, readAnchorLines, verifyAnchors, type AnchorLine } from "./anchor-check.ts";
import { looksLikeBundle, makeBundle, verifyBundle } from "./evidence-bundle.ts";
import { buildResearchExport } from "./research-export.ts";
import { anchorEvidenceFile } from "./anchor-file.ts";
import { checkSetup, parseEnvFile, summarise } from "./check.ts";
import { UserStore, generatePassword, hashPassword, normaliseEmail, validRoles, type OidcConfig, type PersonRole } from "./identity.ts";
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

async function verifyAnchorsFile(evidencePath: string, anchors: readonly AnchorLine[]) {
  return verifyAnchors(await loadEntriesFromFile(evidencePath), anchors);
}

/** Said when timestamp receipts are missing: failing is the default, because a chain on its own proves less. */
function missingReceiptsMessage(anchorsPath: string): string {
  return [
    `No timestamp receipts were found (looked for ${anchorsPath}).`,
    `The chain alone proves nothing was edited or reordered inside this file. It cannot show that the ending was cut off,`,
    `or that the whole file was re-sealed. Only the timestamp receipts can.`,
    ``,
    `  - Put anchors.jsonl beside the evidence file, or pass  --anchors <anchors.jsonl>`,
    `  - Or ask for an evidence bundle (witness export-bundle), which carries both in one file`,
    `  - Or, knowing it proves less, check the chain only with  --chain-only`,
  ].join("\n");
}

/**
 * Reads a multi-workspace config. Keys are never stored in the file: each
 * workspace names the environment variable that holds its key.
 */
/** A workspace's gateway, with its provider key taken from the environment variable it names (never the file). */
function upstreamKeyFor(w: Record<string, unknown>): WorkspaceConfig["proxy"] {
  const p = w.proxy as { port: number; upstream: string; upstreamKey?: string; upstreamKeyEnv?: string; provider?: string };
  if (p.upstreamKey) throw new Error(`Workspace ${String(w.id)}: put the provider key in an environment variable and name it in proxy.upstreamKeyEnv, not in the file`);
  if (!p.upstreamKeyEnv) return { port: p.port, upstream: p.upstream, ...(p.provider ? { provider: p.provider } : {}) };
  const key = process.env[p.upstreamKeyEnv];
  if (!key) throw new Error(`Workspace ${String(w.id)}: environment variable ${p.upstreamKeyEnv} for the provider key is not set`);
  return { port: p.port, upstream: p.upstream, upstreamKey: key, ...(p.provider ? { provider: p.provider } : {}) };
}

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
      return { role: k.role, key: process.env[env]!, ...(k.name ? { name: String(k.name) } : {}), ...(k.agents !== undefined ? { agents: k.agents } : {}) } as WorkspaceKey;
    });
    const policy = typeof w.policy === "string" ? JSON.parse(fs.readFileSync(path.resolve(base, w.policy), "utf-8")) : w.policy;
    return {
      id: String(w.id),
      ...(w.name ? { name: String(w.name) } : {}),
      dataDir: path.resolve(base, String(w.dataDir ?? `./data/${String(w.id)}`)),
      policy: policy as WitnessPolicyFile,
      ...(keyEnv ? { apiKey: process.env[keyEnv]! } : {}),
      ...(keys.length ? { keys } : {}),
      ...(w.proxy ? { proxy: upstreamKeyFor(w) } : {}),
      ...(Array.isArray(w.alerts) ? { alerts: w.alerts as WorkspaceConfig["alerts"] } : {}),
      ...(typeof w.silenceAlert === "string" ? { silenceAlert: w.silenceAlert } : {}),
      // Load this file's policy as a new version on start, even when console edits exist.
      ...(w.forcePolicyFromConfig === true ? { forcePolicyFromConfig: true } : {}),
    } as WorkspaceConfig;
  });
}

/**
 * Single-workspace keys from the environment, one role each. Comma-separate
 * several keys for one role; add a name with name:key (e.g. "jane@bank.com:k3y…").
 * An agent key can be tied to the agents it may act as: "office[office-bot|ops-*]:k3y…".
 */
function keysFromEnv(): WorkspaceKey[] {
  const roles = { WITNESS_AGENT_KEYS: "agent", WITNESS_AUDITOR_KEYS: "auditor", WITNESS_APPROVER_KEYS: "approver", WITNESS_OPERATOR_KEYS: "operator" } as const;
  const out: WorkspaceKey[] = [];
  for (const [env, role] of Object.entries(roles)) {
    for (const item of (process.env[env] ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
      const i = item.lastIndexOf(":");
      if (i <= 0) out.push({ role, key: item });
      else out.push({ role, ...(role === "agent" ? parseAgentKeyName(item.slice(0, i)) : { name: item.slice(0, i) }), key: item.slice(i + 1) });
    }
  }
  return out;
}

/**
 * Company login from the environment. WITNESS_OIDC_ROLES maps groups to roles:
 * "Witness Approvers=approver; Witness Admins=admin; Altar Ops=operator@altar".
 */
function oidcFromEnv(): OidcConfig | undefined {
  const e = process.env;
  if (!e.WITNESS_OIDC_ISSUER) return undefined;
  const missing = ["WITNESS_OIDC_CLIENT_ID", "WITNESS_OIDC_CLIENT_SECRET", "WITNESS_PUBLIC_URL", "WITNESS_OIDC_ROLES"].filter((k) => !e[k]);
  if (missing.length) throw new Error(`Company login needs ${missing.join(", ")}`);
  const roleMap = e.WITNESS_OIDC_ROLES!.split(";").map((s) => s.trim()).filter(Boolean).map((item) => {
    const i = item.lastIndexOf("=");
    const [role, workspace] = item.slice(i + 1).trim().split("@");
    if (i < 1 || !["auditor", "approver", "operator", "admin"].includes(role!)) throw new Error(`WITNESS_OIDC_ROLES: "${item}" should look like "Group name=approver" or "Group name=operator@workspace"`);
    return { group: item.slice(0, i).trim(), role: role as PersonRole, ...(workspace ? { workspace } : {}) };
  });
  return {
    issuer: e.WITNESS_OIDC_ISSUER,
    clientId: e.WITNESS_OIDC_CLIENT_ID!,
    clientSecret: e.WITNESS_OIDC_CLIENT_SECRET!,
    redirectUri: `${e.WITNESS_PUBLIC_URL!.replace(/\/$/, "")}/api/sso/callback`,
    roleMap,
    ...(e.WITNESS_OIDC_LABEL ? { label: e.WITNESS_OIDC_LABEL } : {}),
    ...(e.WITNESS_OIDC_GROUPS_CLAIM ? { groupsClaim: e.WITNESS_OIDC_GROUPS_CLAIM } : {}),
    ...(e.WITNESS_OIDC_DOMAINS ? { allowedDomains: e.WITNESS_OIDC_DOMAINS.split(",").map((d) => d.trim()).filter(Boolean) } : {}),
  };
}

/**
 * Where to copy timestamp receipts off this server. WITNESS_RECEIPT_COPY_S3 is
 * "bucket@region" or "bucket@region/prefix/"; WITNESS_RECEIPT_COPY_DIR (or
 * --receipt-copies) is a folder, ideally a write-once share or another disk.
 */
function receiptCopiesFromEnv(dirFlag?: string): ReceiptCopyConfig[] {
  const e = process.env;
  const out: ReceiptCopyConfig[] = [];
  const dir = dirFlag ?? e.WITNESS_RECEIPT_COPY_DIR;
  if (dir) out.push({ type: "folder", path: path.resolve(dir) });
  if (e.WITNESS_RECEIPT_COPY_S3) {
    const m = /^([^@/]+)@([a-z0-9-]+)(?:\/(.*))?$/.exec(e.WITNESS_RECEIPT_COPY_S3);
    if (!m) throw new Error('WITNESS_RECEIPT_COPY_S3 should look like "my-bucket@eu-west-2" or "my-bucket@eu-west-2/witness/"');
    const days = e.WITNESS_RECEIPT_RETAIN_DAYS !== undefined ? Number(e.WITNESS_RECEIPT_RETAIN_DAYS) : undefined;
    out.push({ type: "s3", bucket: m[1]!, region: m[2]!, ...(m[3] ? { prefix: m[3] } : {}), ...(e.WITNESS_RECEIPT_COPY_S3_ENDPOINT ? { endpoint: e.WITNESS_RECEIPT_COPY_S3_ENDPOINT } : {}), ...(days !== undefined ? { retainDays: days } : {}) });
  }
  return out;
}

/** witness users …: named accounts for people, kept in one file. */
function usersCommand(args: string[]): void {
  const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
  const store = new UserStore(path.resolve(opt("file") ?? process.env.WITNESS_USERS_FILE ?? "./data/users.json"));
  const [sub, emailArg] = [args[1], args[2]];
  const email = normaliseEmail(emailArg ?? "");
  const need = () => { if (!email.includes("@")) { console.error(`Usage: witness users ${sub} <email>`); process.exit(1); } };
  const show = (password: string) => console.log(`\n  Password for ${email} (shown once; send it privately):\n\n    ${password}\n\n  At their first sign-in they add Witness to Google or Microsoft Authenticator.\n`);
  if (sub === "add") {
    need();
    if (store.get(email)) { console.error(`${email} already has an account. Use "witness users reset" for a new password.`); process.exit(1); }
    const role = opt("role") as PersonRole | undefined;
    const roles: Record<string, PersonRole> = role ? { [role === "admin" ? "*" : opt("workspace") ?? "*"]: role } : {};
    const problem = validRoles(roles);
    if (problem) { console.error(`${problem}. Usage: witness users add <email> --role auditor|approver|operator|admin [--workspace <id>] [--name "Full Name"]`); process.exit(1); }
    const password = generatePassword();
    store.put({ email, ...(opt("name") ? { name: opt("name")! } : {}), passwordHash: hashPassword(password), roles, createdAt: new Date().toISOString() });
    console.log(`\x1b[32m✔ Added ${email} as ${role}${roles["*"] ? "" : ` in ${Object.keys(roles)[0]}`}\x1b[0m`);
    show(password);
  } else if (sub === "list") {
    const users = store.all();
    if (!users.length) console.log("No accounts yet. Add one with: witness users add <email> --role approver");
    for (const u of users) console.log(`  ${u.disabled ? "✖" : "✔"} ${u.email.padEnd(36)} ${Object.entries(u.roles).map(([w, r]) => (w === "*" ? r : `${r}@${w}`)).join(", ").padEnd(24)} ${u.totpSecret ? "authenticator set up" : "authenticator not set up yet"}${u.disabled ? "  (disabled)" : ""}`);
  } else if (sub === "disable" || sub === "enable") {
    need();
    const u = store.get(email);
    if (!u) { console.error(`No account for ${email}`); process.exit(1); }
    store.put({ ...u, disabled: sub === "disable" });
    console.log(sub === "disable" ? `✔ ${email} can no longer sign in; open sessions end within a minute.` : `✔ ${email} can sign in again.`);
  } else if (sub === "reset") {
    need();
    const u = store.get(email);
    if (!u) { console.error(`No account for ${email}`); process.exit(1); }
    const password = generatePassword();
    const { totpSecret: _s, totpLastStep: _l, ...rest } = u;
    store.put({ ...rest, passwordHash: hashPassword(password) });
    console.log(`✔ New password for ${email}; their authenticator app must be set up again.`);
    show(password);
  } else if (sub === "remove") {
    need();
    console.log(store.remove(email) ? `✔ Removed ${email}` : `No account for ${email}`);
  } else {
    console.error("Usage: witness users add|list|disable|enable|reset|remove [<email>] [--role …] [--workspace …] [--file users.json]");
    process.exit(1);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (command === "version" || command === "--version" || command === "-v") {
    console.log(`PegBit Witness ${versionLabel()}`);
    return;
  }

  if (!command || command === "--help" || command === "-h") {
    console.log(`
PegBit Witness™ CLI — Tamper-Evident Evidence and Control for AI Agents

COMMANDS:
  import <file>         Seal another AI product's audit export (JSON, JSON Lines or CSV) into the evidence
    --source <name>     Vendor name, e.g. chatgpt-enterprise or m365-copilot (required)
    --server <url>      Witness server (default: WITNESS_URL or http://127.0.0.1:3001); key from WITNESS_API_KEY
    --workspace <id>    Workspace to import into (default: the first the key opens)

  init <name>           Write a deployment folder: live + staging, keys per role, starter policy (watch mode)
    --industry <id>     model-only (default), customer-support, content-moderation, finance, healthcare, education, community
    --domain <domain>   Their domain (console at witness.<domain>)    --out <folder>   Where to write (must be empty)
    --provider <name>   anthropic (default) or openai    --apps-bring-key   Apps keep their own provider key
    --generate-env      Also write .env with new random keys (keep it on the server only)    --list   Show the starters

  upgrade-notice        Write the change notice for the owners of the apps, from the old and new settings (no keys shown)
    --old <file> --new <file>   Old and new workspaces files   --old-env/--new-env <file>   Detect changed key values
    --old-address/--new-address <url>   Gateway address   --when <text>   --out <file>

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
    (keys with one role each; "name:key", comma-separated; tie an agent key to its
    agents with "name[agent-one|ops-*]:key")
    --users <file>      Named accounts for people (password + authenticator app); or WITNESS_USERS_FILE
    --no-shared-sign-in People must sign in as themselves; WITNESS_API_KEY stays as the emergency key
    Company login (OpenID Connect): WITNESS_OIDC_ISSUER, WITNESS_OIDC_CLIENT_ID,
    WITNESS_OIDC_CLIENT_SECRET, WITNESS_PUBLIC_URL (callback is <url>/api/sso/callback),
    WITNESS_OIDC_ROLES ("Group=approver; Admins=admin; Ops=operator@workspace"),
    optional WITNESS_OIDC_LABEL, WITNESS_OIDC_GROUPS_CLAIM, WITNESS_OIDC_DOMAINS

    --receipt-copies <dir>  Copy each timestamp receipt, as it is made, to this folder (a write-once share)
    Off-server receipt copies: WITNESS_RECEIPT_COPY_DIR, or WITNESS_RECEIPT_COPY_S3="bucket@region[/prefix/]"
    (S3 Object Lock, compliance mode; AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY; optional
    WITNESS_RECEIPT_RETAIN_DAYS, default 2555; WITNESS_RECEIPT_COPY_S3_ENDPOINT for S3-compatible stores)

    WITNESS_UPSTREAM_KEY  The AI provider key, held by the gateway so agents never have it
    WITNESS_HEARTBEAT_URL Ping an outside uptime service every minute (WITNESS_HEARTBEAT_SEC to change)
    WITNESS_SMTP_URL      Send invitation and reset links by email: smtps://user:pass@host:465 or smtp://user:pass@host:587
    WITNESS_UPDATE_CHECK  Set to 1 to show a notice when a newer Witness exists (reads a public release list; installs nothing)
    WITNESS_UPDATE_URL    Where that list is (default https://witness.pegbitstudio.com/releases.json)
    WITNESS_ALERT_EMAIL   Email addresses (comma separated) that get alerts; needs WITNESS_SMTP_URL
    WITNESS_SILENCE_ALERT Tell people when records stop arriving: 60@23-6,360 = 60 minutes from 23:00 to 06:00 UTC, 360 otherwise
    WITNESS_MAIL_FROM     Who that email is from, e.g. "PegBit Witness <witness@example.com>"

  watchdog              The outside alarm: run on ANOTHER machine; alerts when Witness or an agent goes quiet
    --server <url>      Witness to watch (default WITNESS_URL); WITNESS_API_KEY should be an auditor key
    --every <s>         Seconds between checks (default 60)
    --quiet-after <min> Alert when nothing is recorded for this long
    --agent-quiet-after <min>  Alert when a known agent does nothing for this long
    --anchor-late-after <min>  Alert when timestamps fall this far behind (default 15)
    --once              Check once and exit (1 if anything is wrong), e.g. from cron
    Alerts go to the same destinations as the server (WITNESS_SLACK_WEBHOOK and the rest)

  users <add|list|disable|enable|reset|remove> [email]   Manage named accounts for people
    --role <role>       auditor, approver, operator or admin (add)
    --workspace <id>    Limit the role to one workspace (add; default every workspace)
    --file <path>       Accounts file (default: WITNESS_USERS_FILE or ./data/users.json)

  proxy                 Start the zero-code reverse proxy gateway
    --port <number>     Port to listen on (default: 8080)
    --upstream <url>    Upstream AI endpoint (default: https://api.openai.com)
    --store <path>      Storage path for append-only log (default: ./evidence.jsonl)

  verify <file>         Cryptographically audit an on-disk evidence chain file
    --anchors <file>    Timestamp receipts to check (default: anchors.jsonl next to the file)
    --copies <dir>      Check against the off-server receipt copies instead (e.g. synced down from S3)
    --workspace <id>    Which workspace's copies to read from <dir>

  anchor <file>         Merkle-batch and anchor an evidence log to a Timestamp Authority
    --batch <id>        Identifier for the batch (default: batch_<timestamp>)

  export-report <file>  Generate a printable evidence report to support audit and legal review
    --out <path>        Output HTML path (default: ./data/demo/audit_report_<id>.html)
    --systemId <id>     AI System Identifier (default: extracted from log)
    --systemName <name> AI System Name (e.g. "Commercial Lending Agent")
    --owner <name>      Legal / Model Risk Owner (e.g. "Name, Role")

  watch [dir]           Monitor a local folder for AI file changes and record into an evidence chain
    --store <path>      Storage path for evidence log (default: <dir>/.witness/evidence.jsonl)
    --agent <id>        Agent identity label (default: local_ai_developer)

EXAMPLES:
  witness serve --policy ./policy.json --proxy-port 8080 --upstream https://api.anthropic.com
  witness proxy --port 8080 --upstream https://api.openai.com --store ./data/audit.jsonl
  witness watch ./src --agent "gemini-developer"
  witness verify ./data/audit.jsonl          (needs anchors.jsonl beside it, or --anchors; --chain-only checks less)
  witness check --config workspaces.json --env-file .env   (finds every problem in a setup before you start it)
  witness export-bundle ./data/audit.jsonl   (evidence and timestamp receipts in ONE file)
  witness research-export ./bundle.json      (counts and event types only, nothing private)
  witness anchor ./data/audit.jsonl          (writes real timestamp receipts to anchors.jsonl; --offline = development only)
  witness watch ./src --anchor-every 5       (timestamps while it runs, and once more when you stop it)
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
      // A bundle is the evidence and its timestamp receipts in one file.
      const head = fs.existsSync(filePath) ? fs.readFileSync(filePath, { encoding: "utf-8", flag: "r" }).slice(0, 400) : "";
      if (looksLikeBundle(head)) {
        const verdict = await verifyBundle(JSON.parse(fs.readFileSync(filePath, "utf-8")));
        if (!verdict.ok) {
          console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m`);
          for (const p of verdict.problems) console.error(`  - ${p}`);
          console.error("");
          process.exit(1);
        }
        console.log(`\n\x1b[32m✔ BUNDLE INTACT\x1b[0m`);
        console.log(`Total Blocks Checked: ${verdict.chain.totalEntries}`);
        console.log(`Sequence Span:        ${verdict.chain.firstSeq} to ${verdict.chain.lastSeq}`);
        if (!verdict.anchors) {
          if (!args.includes("--chain-only")) {
            console.error(`\n\x1b[31m✖ NO TIMESTAMP RECEIPTS\x1b[0m in this bundle.\n${missingReceiptsMessage("(inside the bundle)")}\n`);
            process.exit(3);
          }
          console.log(`Integrity Status:     No entry edited, removed or reordered`);
          console.log(`\x1b[33m! CHAIN ONLY\x1b[0m: no timestamp receipts were checked, so a cut-off ending or a fully re-sealed copy cannot be ruled out.\n`);
        } else {
          const genuine = verdict.anchors.results.filter((r) => r.ok && r.timestamp?.trusted);
          const devOnly = verdict.anchors.results.filter((r) => r.ok && r.timestamp && !r.timestamp.trusted).length;
          console.log(`Timestamp receipts:   ${verdict.anchors.results.length} checked from inside the bundle`);
          if (genuine.length) console.log(`Timestamp signatures: ${genuine.length} genuine (${[...new Set(genuine.map((g) => `${g.timestamp!.authority}, trusted root ${g.timestamp!.root}`))].join("; ")})`);
          if (devOnly) console.log(`\x1b[33m! ${devOnly} receipt(s) from the local development timestamp\x1b[0m: unsigned, not proof to a third party`);
          console.log(`Not yet timestamped:  ${verdict.anchors.unanchored} entr${verdict.anchors.unanchored === 1 ? "y" : "ies"} at the end`);
          console.log(`Integrity Status:     Unaltered since sealing, and matches every timestamp receipt\n`);
        }
        process.exit(0);
      }
      const report = await verifyStreamingEvidenceFile(filePath);
      // The chain alone cannot show a cut-off tail or a fully re-sealed copy; the timestamp receipts can.
      // The off-server copies (--copies) are the strongest source: the server's own operator cannot change them.
      const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
      const copiesDir = opt("copies");
      const anchorsPath = opt("anchors") ?? path.join(path.dirname(filePath), "anchors.jsonl");

      if (report.ok) {
        console.log(`\n\x1b[32m✔ CHAIN INTACT\x1b[0m`);
        console.log(`Total Blocks Checked: ${report.totalEntries}`);
        console.log(`Sequence Span:        ${report.firstSeq} to ${report.lastSeq}`);
        const local = anchorsPath && fs.existsSync(anchorsPath) ? readAnchorLines(anchorsPath) : null;
        const copies = copiesDir ? readReceiptCopies(copiesDir, opt("workspace")) as AnchorLine[] : null;
        if (copies) {
          // Every receipt stored off-server must still be on the server, unchanged.
          const onServer = new Set((local ?? []).map((a) => a.recordHash));
          const missing = copies.filter((c) => !onServer.has(c.recordHash));
          console.log(`Off-server copies:    ${copies.length} receipt(s) read from ${copiesDir}`);
          if (missing.length) {
            console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m: ${missing.length} receipt(s) in the off-server copies are missing or different on the server`);
            for (const m of missing.slice(0, 10)) console.error(`  ${m.receipt.batchId} (entries ${m.receipt.firstSeq}-${m.receipt.lastSeq})`);
            console.error("");
            process.exit(1);
          }
        }
        const source = copies ?? local;
        if (source) {
          const anchors = await verifyAnchorsFile(filePath, source);
          const failed = anchors.results.filter((r) => !r.ok);
          console.log(`Timestamp receipts:   ${anchors.results.length} checked from ${copies ? copiesDir : anchorsPath}`);
          const genuine = anchors.results.filter((r) => r.ok && r.timestamp?.trusted);
          const devOnly = anchors.results.filter((r) => r.ok && r.timestamp && !r.timestamp.trusted).length;
          if (genuine.length) console.log(`Timestamp signatures: ${genuine.length} genuine (${[...new Set(genuine.map((g) => `${g.timestamp!.authority}, trusted root ${g.timestamp!.root}`))].join("; ")})`);
          if (devOnly) console.log(`\x1b[33m! ${devOnly} receipt(s) from the local development timestamp\x1b[0m: unsigned, not proof to a third party`);
          console.log(`Not yet timestamped:  ${anchors.unanchored} entr${anchors.unanchored === 1 ? "y" : "ies"} at the end`);
          if (anchors.endsBeforeReceipts) {
            console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m: ${cutOffMessage(anchors)}\n`);
            process.exit(1);
          }
          if (failed.length) {
            console.error(`\n\x1b[31m✖ VERIFICATION FAILED\x1b[0m: ${failed.length} timestamp receipt(s) do not match this file`);
            for (const f of failed.slice(0, 10)) console.error(`  ${f.batchId}: ${f.reason}`);
            console.error("");
            process.exit(1);
          }
          console.log(`Integrity Status:     Unaltered since sealing, and matches every timestamp receipt${copies ? " kept off the server" : ""}\n`);
        } else if (args.includes("--chain-only")) {
          console.log(`Integrity Status:     No entry edited, removed or reordered`);
          console.log(`\x1b[33m! CHAIN ONLY\x1b[0m: no timestamp receipts were checked, so a cut-off ending or a fully re-sealed copy cannot be ruled out.\n`);
        } else {
          // Not a warning: an auditor who sees "intact" must be able to rely on it.
          console.error(`\n\x1b[31m✖ NO TIMESTAMP RECEIPTS\x1b[0m\n${missingReceiptsMessage(anchorsPath)}\n`);
          process.exit(3);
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
  } else if (command === "init") {
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    if (args.includes("--list")) {
      for (const s of STARTERS) console.log(`${s.id.padEnd(20)} ${s.forWho}`);
      return;
    }
    const name = args[1] && !args[1].startsWith("--") ? args[1] : undefined;
    if (!name) { console.error(`Usage: witness init <name> [--industry ${starterIds()}] [--domain example.org] [--provider anthropic|openai] [--apps-bring-key] [--out <folder>] [--generate-env]\n       witness init --list`); process.exit(1); }
    const scriptPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "deploy", "update-witness.sh");
    const provider = opt("provider");
    if (provider && provider !== "anthropic" && provider !== "openai") { console.error(`--provider must be anthropic or openai`); process.exit(1); }
    try {
      const result = buildDeployment({
        name, ...(opt("industry") ? { starter: opt("industry")! } : {}), ...(opt("domain") ? { domain: opt("domain")! } : {}),
        ...(provider ? { provider: provider as "anthropic" | "openai" } : {}), ...(args.includes("--apps-bring-key") ? { appsBringKey: true } : {}),
        version: opt("version") ?? WITNESS_VERSION, ...(fs.existsSync(scriptPath) ? { updateScript: fs.readFileSync(scriptPath, "utf-8") } : {}),
      });
      const out = path.resolve(opt("out") ?? `./${name}-witness`);
      if (fs.existsSync(out) && fs.readdirSync(out).length) { console.error(`${out} already has files in it. Choose another folder with --out, so nothing is overwritten.`); process.exit(1); }
      fs.mkdirSync(out, { recursive: true });
      for (const [file, text] of Object.entries(result.files)) fs.writeFileSync(path.join(out, file), text, { mode: result.executable.includes(file) ? 0o755 : 0o644 });
      if (args.includes("--generate-env")) {
        const keys = generateKeys(result.keyVariables);
        const lines = result.files[".env.example"]!.split("\n").map((l) => { const m = /^([A-Z0-9_]+)=$/.exec(l); return m && keys[m[1]!] ? `${m[1]}=${keys[m[1]!]}` : l; });
        fs.writeFileSync(path.join(out, ".env"), lines.join("\n"), { mode: 0o600 });
        console.log(`Wrote .env with new random keys. Fill in the AI provider key${provider === "openai" ? " (OpenAI)" : ""}, keep .env on the server only, and never send or commit it.`);
      }
      console.log(`\nWrote the deployment for "${name}" to ${out}\n  ${Object.keys(result.files).join("\n  ")}\n\nNext: read ${path.join(out, "README.md")}\n`);
    } catch (err) { console.error(err instanceof Error ? err.message : String(err)); process.exit(1); }
  } else if (command === "upgrade-notice") {
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    const need = (n: string) => { const v = opt(n); if (!v) { console.error(`Usage: witness upgrade-notice --old <workspaces.json> --new <workspaces.json> [--old-env <file> --new-env <file>] [--old-address <url> --new-address <url>] [--when "date and time"] [--out <file>]`); process.exit(1); } return v!; };
    const readJson = (f: string) => { try { return JSON.parse(fs.readFileSync(f, "utf-8")); } catch (e) { console.error(`Cannot read ${f}: ${(e as Error).message}`); process.exit(1); } };
    const readEnv = (f?: string) => (f ? parseEnvFile(fs.readFileSync(f, "utf-8")) : undefined);
    const notice = buildNotice({
      oldConfig: readJson(need("old")), newConfig: readJson(need("new")),
      ...(opt("old-env") ? { oldEnv: readEnv(opt("old-env"))! } : {}), ...(opt("new-env") ? { newEnv: readEnv(opt("new-env"))! } : {}),
      ...(opt("old-address") ? { oldAddress: opt("old-address")! } : {}), ...(opt("new-address") ? { newAddress: opt("new-address")! } : {}), ...(opt("when") ? { when: opt("when")! } : {}),
    });
    if (opt("out")) { fs.writeFileSync(opt("out")!, notice.text); console.log(`Wrote the change notice (${notice.changes.length} change${notice.changes.length === 1 ? "" : "s"}) to ${opt("out")}`); } else console.log(notice.text);
  } else if (command === "check") {
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    let env: NodeJS.ProcessEnv = { ...process.env };
    const envFile = opt("env-file");
    if (envFile) {
      if (!fs.existsSync(envFile)) { console.error(`Cannot find the settings file ${envFile}`); process.exit(2); }
      env = { ...parseEnvFile(fs.readFileSync(envFile, "utf-8")), ...process.env };
      // A .env file is what the server would see, so it wins over this shell's own variables only where the shell has none.
    }
    const items = await checkSetup({
      ...(opt("config") ? { config: opt("config")! } : {}), ...(opt("policy") ? { policy: opt("policy")! } : {}),
      ...(opt("data") ? { data: opt("data")! } : {}), ...(opt("port") ? { port: Number(opt("port")) } : {}), ...(opt("host") ? { host: opt("host")! } : {}),
      env, online: args.includes("--online"), skipPorts: args.includes("--skip-ports"), containerPaths: args.includes("--container-paths"), secureCookies: args.includes("--secure-cookies") || env.WITNESS_SECURE_COOKIES === "1", trustProxy: args.includes("--trust-proxy"),
    });
    console.log(`
[PegBit Witness] Checking the setup${opt("config") ? ` in ${opt("config")}` : ""} (nothing is started or changed)
`);
    const mark = { ok: "[32m✔[0m", problem: "[31m✖[0m", warning: "[33m![0m", info: "[36m·[0m" } as const;
    for (const i of items) {
      console.log(`${mark[i.level]} ${i.title}`);
      if (i.detail && i.level !== "ok") console.log(`    ${i.detail}`);
    }
    const sum = summarise(items);
    console.log(`
${sum.problems ? `[31m${sum.problems} problem${sum.problems === 1 ? "" : "s"} to fix before starting.[0m` : "[32mNo problems found.[0m"}${sum.warnings ? ` ${sum.warnings} warning${sum.warnings === 1 ? "" : "s"} to read.` : ""}
`);
    process.exit(sum.problems ? 1 : 0);
  } else if (command === "export-bundle") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Usage: witness export-bundle <evidence.jsonl> [--anchors <anchors.jsonl>] [--out <file>] [--no-anchors]");
      process.exit(1);
    }
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    const anchorsPath = opt("anchors") ?? path.join(path.dirname(filePath), "anchors.jsonl");
    const noAnchors = args.includes("--no-anchors");
    if (!noAnchors && !fs.existsSync(anchorsPath)) {
      console.error(`\x1b[31m✖ NO TIMESTAMP RECEIPTS\x1b[0m\n${missingReceiptsMessage(anchorsPath)}\n\nTo export without them on purpose, pass --no-anchors (the bundle will say so).\n`);
      process.exit(3);
    }
    const entries = await loadEntriesFromFile(filePath);
    const anchors = noAnchors ? [] : readAnchorLines(anchorsPath);
    const bundle = makeBundle({ entries, anchors, product: versionLabel(), ...(noAnchors ? { noAnchorsReason: "Exported with --no-anchors" } : {}) });
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    const out = opt("out") ?? `witness-evidence-bundle-${stamp}.json`;
    fs.writeFileSync(out, JSON.stringify(bundle));
    console.log(`\n\x1b[32m✔ Bundle written\x1b[0m: ${out}`);
    console.log(`Entries:   ${bundle.manifest.entries} (${bundle.manifest.firstSeq} to ${bundle.manifest.lastSeq})`);
    console.log(`Receipts:  ${bundle.manifest.anchors}`);
    console.log(`Check it:  witness verify ${out}\n`);
  } else if (command === "research-export") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Usage: witness research-export <evidence.jsonl or bundle.json> [--anchors <anchors.jsonl>] [--out <file>] [--chain-only]");
      process.exit(1);
    }
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    let entries: SealedEntry[];
    let anchors: AnchorLine[] | null;
    const head = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf-8").slice(0, 400) : "";
    if (looksLikeBundle(head)) {
      const b = JSON.parse(fs.readFileSync(filePath, "utf-8")) as { evidence: SealedEntry[]; anchors: AnchorLine[] };
      entries = b.evidence;
      anchors = b.anchors.length ? b.anchors : null;
    } else {
      const anchorsPath = opt("anchors") ?? path.join(path.dirname(filePath), "anchors.jsonl");
      entries = await loadEntriesFromFile(filePath);
      anchors = fs.existsSync(anchorsPath) ? readAnchorLines(anchorsPath) : null;
      if (!anchors && !args.includes("--chain-only")) {
        console.error(`\x1b[31m✖ NO TIMESTAMP RECEIPTS\x1b[0m\n${missingReceiptsMessage(anchorsPath)}\n`);
        process.exit(3);
      }
    }
    const result = await buildResearchExport({ entries, anchors, product: versionLabel() });
    const text = JSON.stringify(result, null, 2) + "\n";
    const out = opt("out");
    if (out) {
      fs.writeFileSync(out, text);
      console.error(`Research export written: ${out} (no file names, paths, agent or tool names, summaries or content)`);
    } else {
      process.stdout.write(text);
    }
    // The numbers are written either way, but a chain that does not verify must not slip into a report quietly.
    if (!result.verification.chainIntact || result.verification.problems.length) process.exit(1);
  } else if (command === "anchor") {
    const filePath = args[1];
    if (!filePath) {
      console.error("Usage: witness anchor <evidence.jsonl> [--anchors <anchors.jsonl>] [--tsa <url>] [--offline]");
      process.exit(1);
    }
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    const offline = args.includes("--offline");
    try {
      console.log(`\n[PegBit Witness] Timestamping ${filePath}${offline ? " (local development timestamp)" : ""}...`);
      const result = await anchorEvidenceFile({ evidencePath: filePath, ...(opt("anchors") ? { anchorsPath: opt("anchors")! } : {}), ...(opt("tsa") ? { tsaUrl: opt("tsa")! } : {}), offline });
      if (!result.record) {
        console.log(`\x1b[32m✔ Nothing new to timestamp\x1b[0m: every entry already has a receipt (${result.anchorsPath}).\n`);
        return;
      }
      const r = result.record.receipt;
      console.log(`\n\x1b[32m✔ TIMESTAMPED\x1b[0m`);
      console.log(`Entries:           ${r.firstSeq} to ${r.lastSeq} (${result.entries})`);
      console.log(`Merkle Root:       ${r.merkleRoot}`);
      console.log(`Time authority:    ${r.tsaAuthority}`);
      console.log(`Anchored At:       ${r.anchoredAt}`);
      console.log(`Receipt written:   ${result.anchorsPath}`);
      if (!result.genuine) console.log(`\x1b[33m! Development timestamp\x1b[0m: unsigned, not proof to a third party. Leave out --offline to use a public time authority.`);
      console.log(`Check it:          witness verify ${filePath}${opt("anchors") ? ` --anchors ${opt("anchors")}` : ""}\n`);
    } catch (err) {
      console.error(`\n\x1b[31m✖ Not timestamped\x1b[0m: ${err instanceof Error ? err.message : err}`);
      console.error("Nothing was written. A development timestamp is never used unless you pass --offline.\n");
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

    let anchorEveryMin = 0;
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--store" && args[i + 1]) storePath = args[i + 1]!;
      if (args[i] === "--agent" && args[i + 1]) agentId = args[i + 1]!;
      if (args[i] === "--anchor-every" && args[i + 1]) anchorEveryMin = Number(args[i + 1]);
    }
    if (!Number.isFinite(anchorEveryMin) || anchorEveryMin < 0) {
      console.error("--anchor-every needs a number of minutes, for example --anchor-every 5");
      process.exit(1);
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

    if (anchorEveryMin > 0) {
      // Genuine third-party timestamps while it runs, and once more on the way out, so the evidence of a long
      // run is not left with an un-timestamped ending.
      const offline = args.includes("--offline");
      const stamp = async (why: string) => {
        try {
          const r = await anchorEvidenceFile({ evidencePath: resolvedStore, offline });
          if (r.record) console.log(`[${new Date().toLocaleTimeString()}] \x1b[1m⏱ Timestamped\x1b[0m entries ${r.record.receipt.firstSeq}-${r.record.receipt.lastSeq} by ${r.record.receipt.tsaAuthority} (${why})`);
        } catch (err) {
          console.error(`[${new Date().toLocaleTimeString()}] \x1b[31m✖ Could not timestamp (${why})\x1b[0m: ${err instanceof Error ? err.message : err}`);
        }
      };
      const timer = setInterval(() => { void stamp("scheduled"); }, anchorEveryMin * 60_000);
      const stop = async () => { clearInterval(timer); await stamp("final"); process.exit(0); };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
      console.log(`Timestamping every ${anchorEveryMin} minute(s) with ${offline ? "a local development timestamp" : "a public time authority"}.`);
    }

    // Keep process alive until interrupted
    await new Promise(() => {});
  } else if (command === "users") {
    usersCommand(args);
  } else if (command === "watchdog") {
    const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i > 0 ? args[i + 1] : undefined; };
    const num = (name: string) => (opt(name) !== undefined ? Number(opt(name)) : undefined);
    const destinations = destinationsFromEnv();
    if (!destinations.length) {
      console.error("The watchdog needs somewhere to send alerts: set WITNESS_SLACK_WEBHOOK, WITNESS_TEAMS_WEBHOOK, WITNESS_ALERT_EMAIL (with WITNESS_SMTP_URL and WITNESS_MAIL_FROM), WITNESS_ALERT_WEBHOOK, WITNESS_SPLUNK_HEC_URL or WITNESS_SYSLOG.");
      process.exit(1);
    }
    const { AlertDispatcher, destinationFromConfig } = await import("./alerts.ts");
    const { Watchdog } = await import("./watchdog.ts");
    const watchdogMailConfig = mailFromEnv();
    const watchdogMail = watchdogMailConfig ? (msg: { to: string; subject: string; text: string }) => sendMail(watchdogMailConfig, msg) : undefined;
    const every = num("every") ?? 60;
    const dog = new Watchdog({
      server: opt("server") ?? process.env.WITNESS_URL ?? "http://127.0.0.1:3001",
      ...(process.env.WITNESS_API_KEY ? { apiKey: process.env.WITNESS_API_KEY } : {}),
      ...(opt("workspace") ? { workspace: opt("workspace")! } : {}),
      ...(num("quiet-after") ? { quietAfterMin: num("quiet-after")! } : {}),
      ...(num("agent-quiet-after") ? { agentQuietAfterMin: num("agent-quiet-after")! } : {}),
      ...(num("anchor-late-after") ? { anchorLateAfterMin: num("anchor-late-after")! } : {}),
      // A single run (cron) has no earlier check to compare with, so one failed check must already raise "unreachable".
      ...(args.includes("--once") ? { unreachableAfter: 1 } : {}),
      alerts: new AlertDispatcher({ destinations: destinations.map((c) => destinationFromConfig(c, watchdogMail)) }),
    });
    console.log(`[Watchdog] Checking ${opt("server") ?? process.env.WITNESS_URL ?? "http://127.0.0.1:3001"} every ${every}s; alerts to ${destinations.length} destination(s).`);
    if (args.includes("--once")) {
      const problems = await dog.check();
      console.log(problems.length ? problems.map((p) => `  ✖ ${p.title}: ${p.detail}`).join("\n") : "  ✔ All checks passed");
      process.exit(problems.length ? 1 : 0);
    }
    await dog.check();
    setInterval(() => void dog.check(), every * 1000);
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
    // No demo policy by default. A missing policy file is an error, unless a trial is asked for in words.
    let policyFile = policyPath ? path.resolve(policyPath) : undefined;
    if (policyFile && !configPath && !fs.existsSync(policyFile)) {
      const trial = path.resolve("examples/demo/policy.json");
      if (process.env.WITNESS_TRIAL_POLICY === "1" && fs.existsSync(trial)) {
        console.warn("\n[Witness] TRIAL MODE: using the demo policy (a fictional bank). Do not use this for real work. Its tenant is locked into the evidence folder, so use a throwaway data folder.\n");
        policyFile = trial;
      } else {
        console.error(`No policy file at ${policyFile}.
Mount your own policy there (see deploy/hosting/policy.default.json for a starting point).
To try Witness with a demo policy (a fictional bank), set WITNESS_TRIAL_POLICY=1. Do not use that for real work.`);
        process.exit(1);
      }
    }
    const proxyPort = opt("proxy-port");
    const dashboardDir = opt("dashboard") ?? (fs.existsSync(path.resolve("dist/console/index.html")) ? path.resolve("dist") : undefined);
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
    // People sign in as themselves by default wherever access keys are in use: the accounts file lives
    // beside the evidence, and an administrator invites people from the console (People).
    const keysInUse = !!process.env.WITNESS_API_KEY || (workspaces ? workspaces.some((w) => w.apiKey || w.keys?.length) : keysFromEnv().length > 0);
    const usersFile = opt("users") ?? process.env.WITNESS_USERS_FILE ?? (keysInUse ? path.join(path.resolve(opt("data") ?? "./data/witness"), "users.json") : undefined);
    const mail = mailFromEnv();
    if (mail) {
      const problem = mailConfigProblem(mail);
      if (problem) { console.error(problem); process.exit(1); }
    }
    const oidc = oidcFromEnv();
    const sharedSignInOff = args.includes("--no-shared-sign-in") || process.env.WITNESS_SHARED_SIGNIN === "off";
    const receiptCopies = receiptCopiesFromEnv(opt("receipt-copies"));

    const server = new WitnessServer({
      ...(workspaces
        ? { workspaces }
        : {
          dataDir: path.resolve(opt("data") ?? "./data/witness"),
          policy: JSON.parse(fs.readFileSync(policyFile!, "utf-8")) as WitnessPolicyFile,
          ...(proxyPort ? { proxy: { port: Number(proxyPort), upstream: opt("upstream") ?? "https://api.anthropic.com", ...(process.env.WITNESS_UPSTREAM_KEY ? { upstreamKey: process.env.WITNESS_UPSTREAM_KEY } : {}) } } : {}),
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
      ...(usersFile ? { usersFile } : {}),
      ...(mail ? { mail } : {}),
      ...(process.env.WITNESS_SILENCE_ALERT ? { silenceAlert: process.env.WITNESS_SILENCE_ALERT } : {}),
      ...(process.env.WITNESS_UPDATE_CHECK === "1" || args.includes("--update-check") ? { updateCheck: { enabled: true, ...(process.env.WITNESS_UPDATE_URL ? { url: process.env.WITNESS_UPDATE_URL } : {}) } } : {}),
      ...(process.env.WITNESS_SESSIONS_FILE ? { sessionsFile: process.env.WITNESS_SESSIONS_FILE } : {}),
      ...(oidc ? { oidc } : {}),
      ...(sharedSignInOff ? { sharedSignIn: false } : {}),
      ...(receiptCopies.length ? { receiptCopies } : {}),
      ...(process.env.WITNESS_HEARTBEAT_URL ? { heartbeat: { url: process.env.WITNESS_HEARTBEAT_URL, ...(process.env.WITNESS_HEARTBEAT_SEC ? { intervalSec: Number(process.env.WITNESS_HEARTBEAT_SEC) } : {}) } } : {}),
    });
    const started = await server.start();

    console.log(`
[1m[36mPegBit Witness server[0m ${versionLabel()}`);
    console.log(`  Console & API:    http://${opt("host") ?? "127.0.0.1"}:${started.port}/console/`);
    for (const w of server.workspaces.values()) {
      console.log(`  Workspace:        ${w.id}${w.proxyPort ? `  (model gateway on port ${w.proxyPort})` : ""}  evidence ${w.evidencePath}`);
    }
    console.log(`  Admin API key:    ${process.env.WITNESS_API_KEY ? (sharedSignInOff ? "emergency use only (every sign-in with it is sealed)" : "required") : "NOT SET (set WITNESS_API_KEY outside local testing)"}`);
    console.log(`  Receipt copies:   ${receiptCopies.length ? receiptCopies.map((c) => (c.type === "s3" ? `s3://${c.bucket}/${c.prefix ?? ""} (locked ${c.retainDays ?? 2555} days)` : c.path)).join(", ") : "none (receipts are kept on this server only)"}`);
    console.log(`  People sign in:   ${[usersFile ? `named accounts (${usersFile})` : "", oidc ? `company login (${oidc.label ?? oidc.issuer})` : "", sharedSignInOff ? "" : "shared keys"].filter(Boolean).join(", ")}`);
    console.log(`  Update notice:    ${process.env.WITNESS_UPDATE_CHECK === "1" || args.includes("--update-check") ? "on (reads a public release list; installs nothing)" : "off (set WITNESS_UPDATE_CHECK=1 to turn on)"}`);
    console.log(`  Invitations:      ${usersFile ? (mail ? `emailed from ${mail.from}` : "an administrator copies the link (set WITNESS_SMTP_URL to send email)") : "off"}`);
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
