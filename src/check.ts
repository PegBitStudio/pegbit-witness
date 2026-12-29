/**
 * `witness check`: test a setup BEFORE starting it. Everything that would stop Witness from starting, or make it
 * start and quietly not do what you meant, is listed in plain words, all at once, instead of one error per try.
 * It changes nothing and starts nothing. Keys are never printed.
 */
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { mailConfigProblem } from "./mail.ts";
import { parseSilenceRules } from "./monitor.ts";
import { keyShapeProblem, probeProviderKey, providerKind } from "./provider-key.ts";
import { validatePolicy } from "./workspace.ts";

export interface CheckItem {
  /** problem: it will not work. warning: it will work, but probably not as meant. ok: fine. info: good to know. */
  readonly level: "ok" | "problem" | "warning" | "info";
  readonly title: string;
  readonly detail?: string;
}

export interface CheckOptions {
  /** Workspaces file (--config), or a single policy file (--policy). */
  readonly config?: string;
  readonly policy?: string;
  readonly data?: string;
  readonly port?: number;
  readonly host?: string;
  /** The settings the server would see (WITNESS_API_KEY and the key variables named in the file). */
  readonly env: NodeJS.ProcessEnv;
  /** Also ask the AI provider whether it accepts the key (needs the network). */
  readonly online?: boolean;
  /** Do not test whether the ports are free (when Witness is already running there). */
  readonly skipPorts?: boolean;
  readonly secureCookies?: boolean;
  readonly trustProxy?: boolean;
  /** The file describes paths inside a container (/data/...): do not test that this machine can write them. */
  readonly containerPaths?: boolean;
  readonly fetch?: typeof fetch;
}

const WORKSPACE_KEYS = new Set(["id", "name", "dataDir", "policy", "keys", "apiKeyEnv", "proxy", "alerts", "silenceAlert", "forcePolicyFromConfig"]);
const PROXY_KEYS = new Set(["port", "upstream", "upstreamKey", "upstreamKeyEnv", "provider"]);
const KEY_KEYS = new Set(["role", "name", "keyEnv", "key", "agents"]);

/** Reads KEY=VALUE lines (a .env file) without expanding anything. */
export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq < 1) continue;
    let value = line.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
    out[line.slice(0, eq).trim()] = value;
  }
  return out;
}

function portFree(port: number, host: string): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.listen(port, host, () => s.close(() => resolve(true)));
  });
}

function writableTarget(file: string): boolean {
  try {
    let dir = path.dirname(path.resolve(file));
    while (!fs.existsSync(dir)) dir = path.dirname(dir);
    fs.accessSync(dir, fs.constants.W_OK);
    if (fs.existsSync(file)) fs.accessSync(file, fs.constants.W_OK);
    return true;
  } catch { return false; }
}

export async function checkSetup(o: CheckOptions): Promise<CheckItem[]> {
  const items: CheckItem[] = [];
  const ok = (title: string, detail?: string) => items.push({ level: "ok", title, ...(detail ? { detail } : {}) });
  const problem = (title: string, detail?: string) => items.push({ level: "problem", title, ...(detail ? { detail } : {}) });
  const warn = (title: string, detail?: string) => items.push({ level: "warning", title, ...(detail ? { detail } : {}) });
  const info = (title: string, detail?: string) => items.push({ level: "info", title, ...(detail ? { detail } : {}) });
  const env = o.env;
  const host = o.host ?? "127.0.0.1";
  const local = host === "localhost" || host === "::1" || host.startsWith("127.");
  const ports: { what: string; port: number }[] = [];

  // ── The server's own settings ─────────────────────────────────────────────
  const admin = env.WITNESS_API_KEY;
  if (!admin) {
    if (local) info("No admin key (WITNESS_API_KEY)", "Fine on this machine only. Set one before Witness listens beyond it.");
    else problem("No admin key (WITNESS_API_KEY)", `Witness refuses to listen on ${host} without a key: anyone who reached it could approve actions and change the policy.`);
  } else if (admin.length < 16) {
    (local ? warn : problem)("The admin key is too short", "Use at least 16 random characters (openssl rand -hex 32).");
  } else ok("Admin key is set");
  if (!local && !o.secureCookies) warn("Cookies are not marked Secure", "Behind HTTPS (Caddy, a load balancer) add --secure-cookies, and --trust-proxy so addresses in the evidence are the real ones.");
  if (o.port !== undefined) ports.push({ what: "the console", port: o.port });

  // ── Optional settings that are easy to get wrong ──────────────────────────
  if (env.WITNESS_SMTP_URL || env.WITNESS_MAIL_FROM) {
    if (!env.WITNESS_SMTP_URL) problem("WITNESS_MAIL_FROM is set but WITNESS_SMTP_URL is not");
    else if (!env.WITNESS_MAIL_FROM) problem("WITNESS_SMTP_URL is set but WITNESS_MAIL_FROM is not", "Say who the email is from.");
    else {
      const p = mailConfigProblem({ url: env.WITNESS_SMTP_URL, from: env.WITNESS_MAIL_FROM });
      if (p) problem("Email settings are not valid", p); else ok("Email settings read correctly", "Use Send test email on the People page to prove they work.");
    }
  }
  if (env.WITNESS_ALERT_EMAIL && !(env.WITNESS_SMTP_URL && env.WITNESS_MAIL_FROM)) problem("WITNESS_ALERT_EMAIL needs email sending", "Set WITNESS_SMTP_URL and WITNESS_MAIL_FROM too.");
  if (env.WITNESS_SILENCE_ALERT) { try { parseSilenceRules(env.WITNESS_SILENCE_ALERT); ok("Silence alert read correctly"); } catch (e) { problem("WITNESS_SILENCE_ALERT cannot be read", (e as Error).message); } }
  if (env.WITNESS_HEARTBEAT_URL) { try { new URL(env.WITNESS_HEARTBEAT_URL); ok("Outside heartbeat address is valid"); } catch { problem("WITNESS_HEARTBEAT_URL is not a web address"); } }
  if (env.WITNESS_RECEIPT_COPY_S3 && !(env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY)) problem("Receipt copies are on but the AWS keys are missing", "Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.");
  if (env.WITNESS_UPDATE_URL) { try { const u = new URL(env.WITNESS_UPDATE_URL); if (u.protocol !== "https:") problem("WITNESS_UPDATE_URL must start with https://"); } catch { problem("WITNESS_UPDATE_URL is not a web address"); } }
  if (env.WITNESS_DASHBOARD_URL) { try { new URL(env.WITNESS_DASHBOARD_URL); } catch { problem("WITNESS_DASHBOARD_URL is not a web address"); } }
  else warn("WITNESS_DASHBOARD_URL is not set", "Alert and invitation links will not point at your console.");

  // ── Workspaces (or the single policy) ─────────────────────────────────────
  if (!o.config && !o.policy) {
    problem("Nothing to check yet", "Give --config <workspaces.json> or --policy <policy.json>.");
    return items;
  }
  let workspaces: Record<string, unknown>[] = [];
  let base = process.cwd();
  if (o.config) {
    const file = path.resolve(o.config);
    base = path.dirname(file);
    if (!fs.existsSync(file)) { problem(`Cannot find the settings file ${o.config}`); return items; }
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as { workspaces?: unknown };
      if (!Array.isArray(parsed.workspaces) || !parsed.workspaces.length) { problem("The settings file has no workspaces", 'It must look like { "workspaces": [ ... ] }.'); return items; }
      workspaces = parsed.workspaces as Record<string, unknown>[];
      ok(`Settings file read: ${workspaces.length} workspace${workspaces.length === 1 ? "" : "s"}`);
    } catch (e) { problem("The settings file is not valid JSON", (e as Error).message); return items; }
  } else {
    workspaces = [{ id: "default", dataDir: o.data ?? "./data/witness", policy: o.policy, proxy: undefined }];
  }

  const seenIds = new Set<string>();
  for (const w of workspaces) {
    const id = String(w.id ?? "");
    const label = `Workspace ${id || "(no id)"}`;
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(id)) problem(`${label}: the id is missing or not URL-safe`, "Use letters, digits, - and _.");
    if (seenIds.has(id)) problem(`${label}: the id is used twice`);
    seenIds.add(id);
    for (const k of Object.keys(w)) if (o.config && !WORKSPACE_KEYS.has(k)) warn(`${label}: "${k}" is not a setting Witness knows`, "A typo here is ignored silently.");

    // Data folder
    const dataDir = path.resolve(base, String(w.dataDir ?? ""));
    if (!w.dataDir) problem(`${label}: no dataDir (where the evidence is kept)`);
    else if (o.containerPaths) info(`${label}: the evidence folder is inside the container (${String(w.dataDir)})`, "Not tested from here: the container's volume holds it.");
    else if (!writableTarget(dataDir)) problem(`${label}: Witness cannot write to ${dataDir}`, "Evidence is stored there. Make it writable by the user Witness runs as.");
    else ok(`${label}: the evidence folder can be written`);

    // Policy
    let policy: { tenantId?: string; mode?: string } | null = null;
    if (typeof w.policy === "string") {
      const pf = path.resolve(base, w.policy);
      if (!fs.existsSync(pf)) problem(`${label}: cannot find the policy file ${w.policy}`, "If you are checking on the host for a container, those paths exist only inside the container.");
      else {
        try { policy = JSON.parse(fs.readFileSync(pf, "utf-8")); } catch (e) { problem(`${label}: the policy file is not valid JSON`, (e as Error).message); }
      }
    } else if (w.policy && typeof w.policy === "object") policy = w.policy as never;
    else if (o.config) problem(`${label}: no policy`);
    if (policy) {
      const errors = validatePolicy(policy);
      if (errors.length) problem(`${label}: the policy has problems`, errors.join("; "));
      else ok(`${label}: the policy is valid (${policy.mode ?? "enforce"} mode, organisation ${policy.tenantId})`);
      if ((policy.mode ?? "enforce") === "enforce" && o.config) info(`${label}: enforce mode blocks actions`, "Use watch mode first (record everything, block nothing) while you learn what is normal.");
      // The policy file is read only on the first start. If evidence already exists, say what will actually be used.
      const history = path.join(dataDir, "policy-history.jsonl");
      if (fs.existsSync(history)) {
        try {
          const last = JSON.parse(fs.readFileSync(history, "utf-8").trim().split("\n").pop()!) as { version: number; policy: { tenantId?: string } };
          if (last.policy.tenantId !== policy.tenantId) problem(`${label}: the organisation in the policy ("${policy.tenantId}") is not the one already recorded ("${last.policy.tenantId}")`, "It cannot change once evidence exists. Use the recorded one.");
          info(`${label}: the policy file is read only on the first start`, `This workspace already has policy version ${last.version}. Change it through the console or PUT /api/policy: edits to the file are ignored.`);
        } catch { /* unreadable history: the server will say so */ }
      }
    }

    // Agents that can run any command are the hardest to keep safe.
    const pol = policy as { tools?: Record<string, { capabilities?: string[] }>; agents?: Record<string, { allowedTools?: string[]; allowedCommands?: unknown }> } | null;
    const runners = Object.entries(pol?.tools ?? {}).filter(([, t]) => t?.capabilities?.includes("execute")).map(([n]) => n);
    const free = Object.entries(pol?.agents ?? {}).filter(([, a]) => a?.allowedCommands === undefined && a?.allowedTools?.some((t) => t === "*" || runners.includes(t)) && runners.length).map(([n]) => n);
    if (free.length) info(`${label}: ${free.length} agent(s) may run commands with no approved list (${free.slice(0, 5).join(", ")}${free.length > 5 ? ", ..." : ""})`, "List the commands each one needs in \"allowedCommands\". Any other command then waits for a person.");

    const policyAgents = Object.keys((policy as { agents?: object } | null)?.agents ?? {}).length;

    // Keys
    const keys = Array.isArray(w.keys) ? (w.keys as Record<string, unknown>[]) : [];
    const seenValues = new Map<string, string>();
    for (const k of keys) {
      const kl = `${label}: the ${String(k.role ?? "?")} key${k.name ? ` "${String(k.name)}"` : ""}`;
      for (const kk of Object.keys(k)) if (!KEY_KEYS.has(kk)) warn(`${kl}: "${kk}" is not a setting Witness knows`);
      if (k.key) { problem(`${kl} is written in the file`, "Put the key in an environment variable and name it with keyEnv."); continue; }
      if (!["agent", "auditor", "approver", "operator"].includes(String(k.role))) { problem(`${kl}: the role must be agent, auditor, approver or operator`); continue; }
      if (k.agents !== undefined && (k.role !== "agent" || !Array.isArray(k.agents) || !k.agents.length || k.agents.some((a) => typeof a !== "string" || !a.trim()))) problem(`${kl}: "agents" must be a list of agent names, on an agent key`);
      const name = String(k.keyEnv ?? "");
      const value = name ? env[name] : undefined;
      if (!name) problem(`${kl}: no keyEnv (the environment variable that holds it)`);
      else if (!value) problem(`${kl}: the environment variable ${name} is not set`);
      else if (value.length < 16) problem(`${kl}: ${name} is too short`, "Use at least 16 random characters.");
      else {
        const same = seenValues.get(value);
        if (same) problem(`${kl} has the same value as ${same}`, "Each role needs its own key, or one leaked key opens everything.");
        else if (admin && value === admin) problem(`${kl} has the same value as the admin key`, "Agents must never hold the admin key.");
        seenValues.set(value, name);
      }
    }
    const loose = keys.filter((k) => k.role === "agent" && k.agents === undefined).length;
    if (loose && policyAgents > 1) info(`${label}: ${loose} agent key(s) may use any agent's name`, "A frozen agent could carry on under another's name. Give each agent its own key and list its name in \"agents\" on that key.");
    if (o.config && !keys.some((k) => k.role === "agent") && w.proxy) info(`${label}: no agent key`, "The gateway then accepts the admin key, which agents should never hold.");

    // Gateway
    if (w.proxy) {
      const p = w.proxy as Record<string, unknown>;
      for (const pk of Object.keys(p)) if (!PROXY_KEYS.has(pk)) warn(`${label}: gateway setting "${pk}" is not one Witness knows`, "A typo here is ignored silently.");
      const port = Number(p.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) problem(`${label}: the gateway port is not a valid number`);
      else if (port > 0) ports.push({ what: `the ${id} gateway`, port });
      let upstream: URL | null = null;
      try { upstream = new URL(String(p.upstream)); } catch { problem(`${label}: the gateway's upstream address is not a web address`); }
      if (p.upstreamKey) problem(`${label}: the AI provider key is written in the file`, "Put it in an environment variable and name it with upstreamKeyEnv.");
      const keyName = p.upstreamKeyEnv ? String(p.upstreamKeyEnv) : "";
      if (keyName) {
        const value = env[keyName];
        if (!value) problem(`${label}: the environment variable ${keyName} (the AI provider key) is not set`);
        else if (upstream) {
          const kind = providerKind(upstream.href, p.provider ? String(p.provider) : undefined);
          const shape = keyShapeProblem(kind, value);
          if (shape) problem(`${label}: the AI provider key looks wrong`, shape);
          else {
            ok(`${label}: the AI provider key looks right for ${kind === "unknown" ? "this provider" : kind}`);
            if (o.online && kind !== "unknown") {
              const r = await probeProviderKey({ upstream: upstream.href, key: value, kind, ...(o.fetch ? { fetch: o.fetch } : {}) });
              if (r.state === "rejected") problem(`${label}: the AI provider REFUSED the key`, "It is wrong, revoked or out of credit.");
              else if (r.state === "ok") ok(`${label}: the AI provider accepted the key`);
              else warn(`${label}: could not ask the AI provider about the key`, r.detail);
            }
          }
        }
        info(`${label}: the gateway holds the provider key`, "Apps must not send their own: the gateway replaces whatever key they send.");
      } else if (upstream) info(`${label}: the gateway holds no provider key`, "Apps send their own key through it, and a wrong one is the app's problem.");
    }

    // Silence alert and alert destinations
    if (typeof w.silenceAlert === "string") { try { parseSilenceRules(w.silenceAlert); } catch (e) { problem(`${label}: silence alert cannot be read`, (e as Error).message); } }
    const hasSilence = typeof w.silenceAlert === "string" || !!env.WITNESS_SILENCE_ALERT;
    const destinations = (Array.isArray(w.alerts) ? w.alerts.length : 0) + ["WITNESS_SLACK_WEBHOOK", "WITNESS_TEAMS_WEBHOOK", "WITNESS_ALERT_WEBHOOK", "WITNESS_SPLUNK_HEC_URL", "WITNESS_SYSLOG", "WITNESS_ALERT_EMAIL", "WITNESS_ALERT_FILE"].filter((n) => env[n]).length;
    if (!destinations) warn(`${label}: nobody will be told about alerts`, hasSilence ? "A silence alert is set, but there is nowhere to send it." : "Blocks, freezes and approvals are recorded, but no Slack, Teams, email or webhook is set up.");
  }

  // ── Accounts file ─────────────────────────────────────────────────────────
  if (env.WITNESS_API_KEY || workspaces.some((w) => Array.isArray(w.keys) && w.keys.length)) {
    const usersFile = env.WITNESS_USERS_FILE ?? path.join(path.resolve(base, String(workspaces[0]?.dataDir ?? "./data/witness")), "..", "users.json");
    if (o.containerPaths) info("The accounts file is inside the container", "Not tested from here.");
    else if (!writableTarget(usersFile)) problem(`Witness cannot save its accounts file (${path.resolve(usersFile)})`, "Inviting people will fail. Put it on a writable volume with WITNESS_USERS_FILE.");
    else ok("The accounts file can be saved");
  }

  // ── Ports ─────────────────────────────────────────────────────────────────
  const dup = ports.find((a, i) => ports.some((b, j) => i !== j && a.port === b.port));
  if (dup) problem(`Port ${dup.port} is used twice`, "Every gateway and the console need their own port.");
  if (!o.skipPorts) {
    for (const p of ports) {
      if (!(await portFree(p.port, host))) problem(`Port ${p.port} (${p.what}) is already in use`, "Is Witness already running? Use --skip-ports to leave this check out.");
    }
    if (ports.length && !dup) ok(`The ports are free (${ports.map((p) => p.port).join(", ")})`);
  }
  return items;
}

export function summarise(items: readonly CheckItem[]): { problems: number; warnings: number } {
  return { problems: items.filter((i) => i.level === "problem").length, warnings: items.filter((i) => i.level === "warning").length };
}
