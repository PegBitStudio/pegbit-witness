/**
 * PegBit Witness — Server
 *
 * One process that hosts one or many workspaces (each a governed AI system or
 * an organisation) and serves:
 *
 *   - Tool gateway (HTTP): agents in any language ask the guard before each
 *     tool call, report what they read and what tools returned.
 *   - Model gateways: a guarded, fail-closed proxy per workspace in front of
 *     OpenAI, Anthropic or Gemini.
 *   - The Witness Console, its live feed, approvals, kill switch, policy
 *     editing, the auditor report and vendor-log import.
 *   - Automatic RFC 3161 anchoring of every workspace's evidence.
 *
 * Access: the admin key opens every workspace; a workspace key opens only its
 * own. Either works as a Bearer token or through console sign-in.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import nodeCrypto from "node:crypto";
import type { AlertDestinationConfig, WitnessAlert } from "./alerts.ts";
import type { SealedEntry } from "./contract.ts";
import { agentNameAllowed, WitnessBlockedError, type ContentSource } from "./guard.ts";
import { receiptCopyTarget, type ReceiptCopyConfig } from "./receipt-copies.ts";
import { startHeartbeat } from "./watchdog.ts";
import { versionLabel, WITNESS_VERSION } from "./version.ts";
import { UpdateChecker } from "./updates.ts";
import { makeBundle } from "./evidence-bundle.ts";
import { OidcClient, UserStore, checkPassword, emailProblem, hashPassword, newLinkToken, newTotpSecret, normaliseEmail, otpauthUrl, passwordProblem, validRoles, verifyTotp, type OidcConfig, type RoleGrants, type UserRecord } from "./identity.ts";
import { sendMail, type MailConfig, type MailMessage } from "./mail.ts";
import { buildAuditorReport } from "./report-pdf.ts";
import { Workspace, type AnchorRecord, type PendingApproval, type WitnessPolicyFile, type KeyRole, type WorkspaceConfig, type WorkspaceKey, type WorkspaceRuntime } from "./workspace.ts";

export type { AnchorRecord, KeyRole, PendingApproval, WitnessPolicyFile, WorkspaceConfig, WorkspaceKey } from "./workspace.ts";

export interface WitnessServerOptions {
  /** Single-workspace form: evidence folder, policy and gateway. */
  readonly dataDir?: string;
  readonly policy?: WitnessPolicyFile;
  readonly proxy?: { readonly port: number; readonly upstream: string };
  readonly alerts?: readonly AlertDestinationConfig[];
  /** Single-workspace form: keys with one role each (see WorkspaceKey). */
  readonly keys?: readonly WorkspaceKey[];
  /** Multi-workspace form. When set, the single-workspace fields above are ignored. */
  readonly workspaces?: readonly WorkspaceConfig[];
  /** Dashboard API, tool gateway and live feed. Default 3001. */
  readonly port?: number;
  /** Interface to listen on. Default 127.0.0.1; use 0.0.0.0 in a container. */
  readonly host?: string;
  /** Allow listening beyond this machine with no access key at all. Off by default: an open server can be steered by anyone who reaches it. */
  readonly allowNoAuth?: boolean;
  /** Folder holding the built console (dist/). When set, the server serves it. */
  readonly dashboardDir?: string;
  /** Seconds between anchoring runs. 0 disables. Default 60. */
  readonly anchorIntervalSec?: number;
  /** RFC 3161 endpoint. Default DigiCert's public TSA. */
  readonly tsaUrl?: string;
  /** Use the local mock TSA instead of a public one (offline development only). */
  readonly offlineTsa?: boolean;
  /** Seconds a "review" decision waits for a person before it is refused. Default 120. */
  readonly approvalTimeoutSec?: number;
  /** Link included in alerts so responders can open the console. */
  readonly dashboardUrl?: string;
  /**
   * Admin key. When set, every endpoint except /api/health requires a key:
   * this one (all workspaces) or a workspace's own key (that workspace only).
   */
  readonly apiKey?: string;
  /** Browser origins allowed to call the API from another site (CORS). Empty by default. */
  readonly corsOrigins?: readonly string[];
  /**
   * Behind a reverse proxy (TLS terminator, load balancer): take the client address
   * from the last X-Forwarded-For entry, which the proxy itself adds.
   */
  readonly trustProxy?: boolean;
  /** Mark the session cookie Secure (set when the console is served over HTTPS). */
  readonly secureCookies?: boolean;
  /** Load each workspace's configured policy as a new version even when edited versions exist. */
  readonly forcePolicyFromConfig?: boolean;
  readonly log?: (line: string) => void;
  /** Optional AI second opinion on untrusted content (see second-opinion.ts). Off by default. */
  readonly secondOpinion?: WorkspaceRuntime["secondOpinion"];
  /** Named accounts (email, password and authenticator app), managed with `witness users`. */
  readonly usersFile?: string;
  /** Company login over OpenID Connect (Okta, Entra ID, Google, Ping, Keycloak…). */
  readonly oidc?: OidcConfig;
  /**
   * Whether people may sign in with shared role keys. Default true. Set false
   * once everyone signs in as themselves: role keys then work for agents only,
   * and the admin key stays as the emergency way in, with every use sealed.
   */
  readonly sharedSignIn?: boolean;
  /** Hours a person's console session lasts. Default 8. */
  /** How long a person stays signed in without using the console. Default 8. Using it keeps the session going. */
  readonly personSessionHours?: number;
  /** The most a session can last in total, however active. Default 24. */
  readonly sessionMaxHours?: number;
  /** Tell people when records stop arriving, for every workspace that does not set its own: "60@23-6,360". */
  readonly silenceAlert?: string;
  readonly monitorCheckEverySec?: number;
  /** For tests. */
  readonly providerFetch?: typeof fetch;
  /** Look for a newer Witness (off unless asked for). Only reads a public release list; installs nothing. */
  readonly updateCheck?: { readonly enabled: boolean; readonly url?: string; readonly fetch?: typeof fetch; readonly version?: string };
  /**
   * Where signed-in people are remembered across restarts. Default: beside the accounts file.
   * Shared access-key sessions are never saved, so changing a key still ends them.
   */
  readonly sessionsFile?: string;
  /** Email sending for invitation and reset links. Without it, an administrator copies the link. */
  readonly mail?: MailConfig;
  /** Replaces the real mail sender (tests). */
  readonly mailSender?: (msg: MailMessage) => Promise<void>;
  /** Copy every timestamp receipt, as it is made, to write-once storage off this server. */
  readonly receiptCopies?: readonly ReceiptCopyConfig[];
  /** Ping this outside uptime service every `intervalSec` (default 60); it alerts when the pings stop. */
  readonly heartbeat?: { readonly url: string; readonly intervalSec?: number };
}

/** What a request may reach: every workspace, or a set of them. */
/** What a key may do in one workspace. "full" is the all-in-one workspace key. */
type Grant = { readonly role: KeyRole | "full"; readonly name?: string; /** Agent keys: the only agents it may act as. */ readonly agents?: readonly string[] };
/** What a request may reach: every workspace (admin key), or named workspaces with a role in each. */
type Scope = { readonly all: true; readonly name?: string } | { readonly all: false; readonly grants: ReadonlyMap<string, Grant> };
/** Who a console session belongs to, when a person signed in as themselves. */
type Person = { readonly email: string; readonly via: "password" | "sso"; checked: number };
/** A person's sign-in kept on disk so an update or restart does not sign everyone out. Only a hash of the cookie is stored. */
type PersistedSession = {
  readonly email: string; readonly via: "password" | "sso"; expires: number; readonly idleMs: number; readonly born: number;
  readonly scope: { readonly all: true; readonly name?: string } | { readonly all: false; readonly grants: readonly (readonly [string, Grant])[] };
};
const RANK: Record<string, number> = { auditor: 1, approver: 2, operator: 3, full: 3 };
const ROLE_LABEL: Record<string, string> = { agent: "an agent key", auditor: "an auditor key", approver: "an approver key", operator: "an operator key" };

/** "admin of every workspace" / "auditor in acme, operator in globex": for the evidence record. */
function describeRoles(roles: RoleGrants): string {
  return Object.entries(roles).map(([ws, r]) => (ws === "*" ? `${r} of every workspace` : `${r} in ${ws}`)).join(", ");
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class WitnessServer {
  readonly workspaces = new Map<string, Workspace>();
  private readonly options: WitnessServerOptions;
  private server: http.Server | null = null;
  /** Console sign-in sessions: token → expiry and scope. */
  private readonly sessions = new Map<string, { expires: number; idleMs: number; born: number; scope: Scope; person?: Person; emergency?: boolean }>();
  /** Failed sign-in times per client address, for throttling. */
  private readonly failedSignIns = new Map<string, number[]>();
  private readonly failedKeys = new Map<string, number[]>();
  /** Failed password or code attempts per account, so one account cannot be guessed from many addresses. */
  private readonly failedAccounts = new Map<string, number[]>();
  /** Password accepted, authenticator code still to come: token → account and expiry. */
  private readonly pendingMfa = new Map<string, { email: string; enrolSecret?: string; expires: number; tries: number }>();
  private heartbeatTimer?: NodeJS.Timeout;
  private readonly users?: UserStore;
  private readonly persisted = new Map<string, PersistedSession>();
  private readonly sessionsFile?: string;
  /** Authenticator apps being set up from "My account": session token to the new secret. */
  private readonly pendingAuthenticator = new Map<string, { secret: string; expires: number; tries: number }>();
  private readonly mailer?: (msg: MailMessage) => Promise<void>;
  private readonly updates: UpdateChecker;
  /** "Forgot my password" requests per account, so nobody can be flooded with email. */
  private readonly forgotRequests = new Map<string, number[]>();
  private readonly testMails: number[] = [];
  private readonly oidc?: OidcClient;
  private readonly log: (line: string) => void;

  constructor(options: WitnessServerOptions) {
    this.options = options;
    this.log = options.log ?? ((l) => console.log(l));
    if (options.usersFile) this.users = new UserStore(options.usersFile);
    this.updates = new UpdateChecker({
      enabled: !!options.updateCheck?.enabled, current: options.updateCheck?.version ?? WITNESS_VERSION,
      ...(options.updateCheck?.url ? { url: options.updateCheck.url } : {}), ...(options.updateCheck?.fetch ? { fetch: options.updateCheck.fetch } : {}), log: this.log,
    });
    this.mailer = options.mailSender ?? (options.mail ? (msg) => sendMail(options.mail!, msg) : undefined);
    this.sessionsFile = options.sessionsFile ?? (options.usersFile ? path.join(path.dirname(path.resolve(options.usersFile)), "sessions.json") : undefined);
    this.loadPersisted();
    if (options.oidc) {
      if (!options.oidc.roleMap?.length) throw new Error("Company login needs a roleMap: which groups get which role");
      this.oidc = new OidcClient(options.oidc);
    }
    if (options.sharedSignIn === false && !options.usersFile && !options.oidc) throw new Error("sharedSignIn is off but no other way to sign in is set up: add usersFile or oidc");
    const configs: WorkspaceConfig[] = options.workspaces?.length
      ? [...options.workspaces]
      : [{ id: "default", dataDir: requireOpt(options.dataDir, "dataDir"), policy: requireOpt(options.policy, "policy"), proxy: options.proxy, alerts: options.alerts, ...(options.keys ? { keys: options.keys } : {}) }];
    const runtime = {
      anchorIntervalSec: options.anchorIntervalSec ?? 60,
      approvalTimeoutSec: options.approvalTimeoutSec ?? 120,
      offlineTsa: !!options.offlineTsa,
      tsaUrl: options.tsaUrl,
      dashboardUrl: options.dashboardUrl,
      host: options.host ?? "127.0.0.1",
      fallbackGatewayKey: options.apiKey,
      secondOpinion: options.secondOpinion,
      receiptCopies: (options.receiptCopies ?? []).map(receiptCopyTarget),
      ...(this.mailer ? { mail: this.mailer } : {}),
      ...(options.silenceAlert ? { silenceAlert: options.silenceAlert } : {}),
      ...(options.monitorCheckEverySec ? { monitorCheckEverySec: options.monitorCheckEverySec } : {}),
      ...(options.providerFetch ? { providerFetch: options.providerFetch } : {}),
      log: this.log,
    };
    for (const c of configs) {
      if (this.workspaces.has(c.id)) throw new Error(`Workspace id ${c.id} is used twice`);
      this.workspaces.set(c.id, new Workspace({ ...c, forcePolicyFromConfig: c.forcePolicyFromConfig ?? options.forcePolicyFromConfig }, runtime));
    }
  }

  // ── Single-workspace conveniences (the first workspace) ──────────────────

  /** The first workspace: the only one in single-workspace deployments. */
  get primary(): Workspace { return this.workspaces.values().next().value!; }
  get guard() { return this.primary.guard; }
  get alerts() { return this.primary.alerts; }
  get sink() { return this.primary.store; }
  get evidencePath() { return this.primary.evidencePath; }
  get anchorsPath() { return this.primary.anchorsPath; }
  readChain(): Promise<SealedEntry[]> { return this.primary.readChain(); }
  readAnchors(): Promise<AnchorRecord[]> { return this.primary.readAnchors(); }
  anchorNow(): Promise<AnchorRecord | null> { return this.primary.anchorNow(); }
  verify() { return this.primary.verify(); }
  pendingApprovals(): PendingApproval[] { return this.primary.pendingApprovals(); }
  resolveApproval(id: string, approved: boolean, approverId: string) { return this.primary.resolveApproval(id, approved, approverId); }

  async start(): Promise<{ port: number; proxyPort?: number; proxyPorts: Record<string, number> }> {
    const host = this.options.host ?? "127.0.0.1";
    const local = host === "localhost" || host === "::1" || host.startsWith("127.");
    if (!local && !this.authRequired && !this.options.allowNoAuth) {
      throw new Error(`Refusing to listen on ${host} with no access key: anyone who reaches it could approve actions, unfreeze agents and change policy. Set WITNESS_API_KEY (or role keys), or pass --no-auth to accept the risk.`);
    }
    const short = [this.options.apiKey, ...[...this.workspaces.values()].map((w) => w.apiKey)].some((k) => k && k.length < 16);
    if (!local && short) throw new Error("Access keys must be at least 16 characters when Witness listens beyond this machine.");
    for (const w of this.workspaces.values()) await w.start();
    if (this.users) {
      // Invitations save accounts to disk. Say so now, not when the first invitation fails.
      try {
        fs.mkdirSync(path.dirname(path.resolve(this.users.file)), { recursive: true });
        fs.accessSync(path.dirname(path.resolve(this.users.file)), fs.constants.W_OK);
        if (fs.existsSync(this.users.file)) fs.accessSync(this.users.file, fs.constants.W_OK);
      } catch (err) {
        this.log(`[People] WARNING: Witness cannot write its accounts file (${this.users.file}): ${(err as NodeJS.ErrnoException).code ?? (err as Error).message}. Inviting people will fail until that location is writable. Mount a writable volume there, or set WITNESS_USERS_FILE.`);
      }
    }
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        if (res.headersSent) { res.end(); return; }
        const accountsProblem = this.accountsFileProblem(err);
        const status = accountsProblem ? 422 : err instanceof HttpError ? err.status : typeof (err as { status?: number }).status === "number" ? (err as { status: number }).status : 500;
        if (accountsProblem) this.log(`[People] ${accountsProblem}`);
        // Unexpected failures are logged here, not described to the caller.
        if (status >= 500) this.log(`[Error] ${req.method} ${req.url?.split("?")[0]}: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
        // An unread oversized body would poison a reused connection.
        if (status === 413) res.setHeader("Connection", "close");
        this.json(res, status, { error: accountsProblem ?? (status >= 500 ? "Internal error; see the Witness server log" : err instanceof Error ? err.message : String(err)) });
      });
    });
    const port = await new Promise<number>((resolve, reject) => {
      this.server!.on("error", reject);
      this.server!.listen(this.options.port ?? 3001, this.options.host ?? "127.0.0.1", () => resolve((this.server!.address() as { port: number }).port));
    });
    this.boundPort = port;
    this.updates.start();
    if (this.options.heartbeat) {
      // Says only that Witness is alive and how much it has recorded: no keys, no content.
      this.heartbeatTimer = startHeartbeat(this.options.heartbeat.url, this.options.heartbeat.intervalSec ?? 60, async () => ({
        at: new Date().toISOString(),
        workspaces: [...this.workspaces.values()].map((w) => ({ id: w.id, entries: w.count() })),
      }), this.log);
    }
    const proxyPorts: Record<string, number> = {};
    for (const w of this.workspaces.values()) if (w.proxyPort) proxyPorts[w.id] = w.proxyPort;
    return { port, proxyPort: this.primary.proxyPort, proxyPorts };
  }

  async stop(): Promise<void> {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.updates.stop();
    for (const w of this.workspaces.values()) await w.stop();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  // ── Auth ──────────────────────────────────────────────────────────────────

  private get authRequired(): boolean {
    return !!this.options.apiKey || !!this.users || !!this.oidc || [...this.workspaces.values()].some((w) => w.apiKey || w.keys.length);
  }

  private get sharedSignIn(): boolean { return this.options.sharedSignIn !== false; }

  /**
   * Which workspaces a presented key opens, or null if it opens none. With
   * shared sign-in off, role keys for people stop working and all-in-one
   * workspace keys work for agents only; the admin key remains for emergencies.
   */
  private scopeForKey(candidate: string | undefined): Scope | null {
    if (!candidate) return null;
    const matches = (key: string | undefined) => {
      if (!key) return false;
      const a = Buffer.from(candidate);
      const b = Buffer.from(key);
      return a.length === b.length && nodeCrypto.timingSafeEqual(a, b);
    };
    if (matches(this.options.apiKey)) return { all: true };
    const grants = new Map<string, Grant>();
    for (const w of this.workspaces.values()) {
      if (matches(w.apiKey)) { grants.set(w.id, { role: this.sharedSignIn ? "full" : "agent" }); continue; }
      const k = w.keys.find((x) => matches(x.key));
      if (k && (this.sharedSignIn || k.role === "agent")) grants.set(w.id, { role: k.role, ...(k.name ? { name: k.name } : {}), ...(k.agents ? { agents: k.agents } : {}) });
    }
    return grants.size ? { all: false, grants } : null;
  }

  /** What a person's roles open: "*" for every workspace, or named ones. Their email is sealed with what they do. */
  private scopeForPerson(email: string, roles: RoleGrants): Scope | null {
    if (roles["*"] === "admin") return { all: true, name: email };
    const grants = new Map<string, Grant>();
    const role = (r: string): KeyRole => (r === "admin" ? "operator" : r) as KeyRole;
    for (const w of this.workspaces.values()) {
      const r = roles[w.id] ?? roles["*"];
      if (r) grants.set(w.id, { role: role(r), name: email });
    }
    return grants.size ? { all: false, grants } : null;
  }

  /**
   * The sign-in cookie's name is different for each Witness deployment. Browsers share cookies between
   * ports on the same address, so with one fixed name, signing in to staging (for example :8448) silently
   * signed you out of live (:8445) and the other way round. The name comes from what tells deployments
   * apart: their workspaces, their console address and the port they listen on.
   */
  private cookieNameCache?: string;
  private get sessionCookie(): string {
    if (!this.cookieNameCache) {
      let origin = "";
      try { origin = this.options.dashboardUrl ? new URL(this.options.dashboardUrl).host : ""; } catch { /* not a URL */ }
      const parts = [[...this.workspaces.keys()].sort().join(","), origin, String(this.boundPort || this.options.port || "")].join("|");
      this.cookieNameCache = `witness_session_${nodeCrypto.createHash("sha256").update(parts).digest("hex").slice(0, 8)}`;
    }
    return this.cookieNameCache;
  }
  private boundPort = 0;

  private sessionToken(req: http.IncomingMessage): string | undefined {
    return new RegExp(String.raw`(?:^|;\s*)${this.sessionCookie}=([A-Za-z0-9_-]+)`).exec(req.headers.cookie ?? "")?.[1];
  }

  private static hashToken(token: string): string {
    return nodeCrypto.createHash("sha256").update(token).digest("hex");
  }

  private loadPersisted(): void {
    if (!this.sessionsFile || !fs.existsSync(this.sessionsFile)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.sessionsFile, "utf-8")) as { sessions?: Record<string, PersistedSession> };
      const now = Date.now();
      for (const [hash, p] of Object.entries(raw.sessions ?? {})) if (p && p.expires > now) this.persisted.set(hash, p);
    } catch (err) {
      this.log(`[Auth] Could not read ${this.sessionsFile}; everyone signs in again: ${(err as Error).message}`);
    }
  }

  private savePersisted(): void {
    if (!this.sessionsFile) return;
    const now = Date.now();
    for (const [hash, p] of this.persisted) if (p.expires <= now) this.persisted.delete(hash);
    try {
      fs.mkdirSync(path.dirname(path.resolve(this.sessionsFile)), { recursive: true });
      const tmp = `${this.sessionsFile}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ sessions: Object.fromEntries(this.persisted) }) + "\n", { mode: 0o600 });
      fs.renameSync(tmp, this.sessionsFile);
    } catch (err) {
      // Sign-in still works; only surviving a restart is lost.
      this.log(`[Auth] Could not save signed-in sessions to ${this.sessionsFile}: ${(err as Error).message}`);
    }
  }

  private serialiseScope(scope: Scope): PersistedSession["scope"] {
    return scope.all ? { all: true, ...(scope.name ? { name: scope.name } : {}) } : { all: false, grants: [...scope.grants.entries()] };
  }

  /** A person who signed in before a restart: bring their session back from disk. */
  private rehydrate(token: string): (typeof this.sessions extends Map<string, infer V> ? V : never) | undefined {
    const p = this.persisted.get(WitnessServer.hashToken(token));
    if (!p || p.expires <= Date.now()) return undefined;
    const scope: Scope = p.scope.all ? { all: true, ...(p.scope.name ? { name: p.scope.name } : {}) } : { all: false, grants: new Map(p.scope.grants) };
    const session = { expires: p.expires, idleMs: p.idleMs, born: p.born, scope, person: { email: p.email, via: p.via, checked: 0 } as Person };
    this.sessions.set(token, session);
    return session;
  }

  /** The key a request presents: `Authorization: Bearer <key>` or `x-witness-key: <key>` (the same header the model gateway uses). */
  private presentedKey(req: http.IncomingMessage): string | undefined {
    return /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? (typeof req.headers["x-witness-key"] === "string" ? req.headers["x-witness-key"] : undefined);
  }

  private scopeOf(req: http.IncomingMessage): Scope | null {
    if (!this.authRequired) return { all: true };
    const byKey = this.scopeForKey(this.presentedKey(req));
    if (byKey) return byKey;
    const token = this.sessionToken(req);
    const s = token ? (this.sessions.get(token) ?? this.rehydrate(token)) : undefined;
    if (s && s.expires > Date.now() && this.stillAllowed(s)) return s.scope;
    if (token) this.sessions.delete(token);
    return null;
  }

  /** A disabled or removed account loses its open sessions within a minute. */
  private stillAllowed(s: { person?: Person }): boolean {
    if (s.person?.via !== "password" || !this.users || Date.now() - s.person.checked < 60_000) return true;
    const u = this.users.get(s.person.email);
    if (!u || u.disabled) return false;
    s.person.checked = Date.now();
    return true;
  }

  private startSession(req: http.IncomingMessage, res: http.ServerResponse, scope: Scope, extra: { person?: Person; emergency?: boolean } = {}): void {
    const token = nodeCrypto.randomBytes(32).toString("base64url");
    const idleMs = (extra.person ? (this.options.personSessionHours ?? 8) * 3600 : 12 * 60 * 60) * 1000;
    const now = Date.now();
    this.sessions.set(token, { expires: now + idleMs, idleMs, born: now, scope, ...extra });
    if (extra.person && !extra.emergency) {
      this.persisted.set(WitnessServer.hashToken(token), { email: extra.person.email, via: extra.person.via, expires: now + idleMs, idleMs, born: now, scope: this.serialiseScope(scope) });
      this.savePersisted();
    }
    res.setHeader("Set-Cookie", this.cookieHeader(req, token, Math.round(idleMs / 1000)));
  }

  private cookieHeader(req: http.IncomingMessage, token: string, maxAgeSec: number): string {
    // Behind a TLS proxy the cookie must also be marked Secure.
    const secure = this.options.secureCookies || req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
    return `${this.sessionCookie}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.max(1, maxAgeSec)}${secure}`;
  }

  /**
   * Using the console keeps a person signed in: when less than half of the idle time is left, the session
   * (and its cookie) is extended. A hard cap (default 24 hours in total) still makes everyone sign in again.
   */
  private renewSession(req: http.IncomingMessage, res: http.ServerResponse): void {
    const token = this.sessionToken(req);
    const s = token ? this.sessions.get(token) : undefined;
    if (!token || !s) return;
    const now = Date.now();
    if (s.expires - now > s.idleMs / 2) return;
    const next = Math.min(now + s.idleMs, s.born + (this.options.sessionMaxHours ?? 24) * 3_600_000);
    if (next <= s.expires) return;
    s.expires = next;
    const saved = this.persisted.get(WitnessServer.hashToken(token));
    if (saved) { saved.expires = next; this.savePersisted(); }
    res.setHeader("Set-Cookie", this.cookieHeader(req, token, Math.round((next - now) / 1000)));
  }

  /** A plain explanation when the accounts file cannot be saved, instead of "Internal error". */
  private accountsFileProblem(err: unknown): string | null {
    const e = err as NodeJS.ErrnoException;
    const file = this.users?.file;
    if (!file || !e?.code || !["EACCES", "EROFS", "EPERM", "ENOTDIR", "ENOENT", "EISDIR", "ENOSPC", "EEXIST"].includes(e.code)) return null;
    if (e.path && !path.resolve(String(e.path)).startsWith(path.resolve(path.dirname(file)))) return null;
    return `Witness cannot save its accounts file (${file}): ${e.code}. Make that location writable, or set WITNESS_USERS_FILE to a place Witness can write, such as the evidence volume.`;
  }

  /** Seal a sign-in into every workspace it opens, so access itself is auditable. */
  private async sealSignIn(scope: Scope, who: string, how: string, ip: string): Promise<void> {
    for (const w of this.consoleVisible(scope)) await w.recordAccess(who, how, ip).catch((e) => this.log(`[Auth] Could not seal sign-in in ${w.id}: ${e.message}`));
  }

  private throttled(ip: string, account?: string): boolean {
    const since = Date.now() - 600_000;
    const byIp = (this.failedSignIns.get(ip) ?? []).filter((t) => t > since).length >= 5;
    const byAccount = account ? (this.failedAccounts.get(account) ?? []).filter((t) => t > since - 300_000).length >= 5 : false;
    return byIp || byAccount;
  }

  private signInFailed(ip: string, account?: string): void {
    const since = Date.now() - 900_000;
    this.failedSignIns.set(ip, [...(this.failedSignIns.get(ip) ?? []).filter((t) => t > since), Date.now()]);
    if (account) {
      if (this.failedAccounts.size > 10_000) this.failedAccounts.clear();
      this.failedAccounts.set(account, [...(this.failedAccounts.get(account) ?? []).filter((t) => t > since), Date.now()]);
    }
  }

  private visible(scope: Scope): Workspace[] {
    return [...this.workspaces.values()].filter((w) => scope.all || scope.grants.has(w.id));
  }

  /** Workspaces this scope may open in the console (agent keys cannot). */
  private consoleVisible(scope: Scope): Workspace[] {
    return this.visible(scope).filter((w) => this.grantFor(scope, w).role !== "agent");
  }

  private grantFor(scope: Scope, w: Workspace): Grant {
    return scope.all ? { role: "full", ...(scope.name ? { name: scope.name } : {}) } : scope.grants.get(w.id)!;
  }

  /** Refuses the request unless the key's role allows it. */
  private requireRole(grant: Grant, need: KeyRole, action: string): void {
    const ok = need === "agent" ? grant.role === "agent" || grant.role === "full" : grant.role !== "agent" && (RANK[grant.role] ?? 0) >= RANK[need]!;
    if (!ok) throw new HttpError(403, `${grant.role === "full" ? "This key" : `This is ${ROLE_LABEL[grant.role]}; it`} cannot ${action}`);
  }

  /** The person recorded for an action: the key's name when it has one, otherwise what they typed. */
  private actor(grant: Grant, typed: unknown, fallback: string): string {
    return grant.name ?? (String(typed ?? "").trim() || fallback);
  }

  /** The workspace a request names (query, header or body), defaulting to the first it may see. */
  private pick(scope: Scope, requested: string | null | undefined): Workspace {
    const id = requested || this.visible(scope)[0]?.id;
    const w = id ? this.workspaces.get(id) : undefined;
    if (!w) throw new HttpError(404, `No workspace ${requested ?? ""}`.trim());
    if (!scope.all && !scope.grants.has(w.id)) throw new HttpError(403, `This key does not open workspace ${w.id}`);
    return w;
  }

  /** POST signs in and sets an HttpOnly cookie; DELETE signs out; GET reports state. */
  private async handleSession(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (req.method === "GET") {
      const s = this.scopeOf(req);
      const token = this.sessionToken(req);
      const person = token ? (this.sessions.get(token) ?? this.rehydrate(token))?.person : undefined;
      this.json(res, 200, {
        required: this.authRequired,
        signedIn: !!s && this.consoleVisible(s).length > 0,
        methods: { key: this.sharedSignIn || !!this.options.apiKey, keyEmergencyOnly: !this.sharedSignIn, password: !!this.users, forgot: !!this.users && !!this.mailer && !!this.consoleOrigin(), sso: this.oidc ? { label: this.options.oidc!.label ?? "your company login" } : null },
        ...(person ? { person: { email: person.email, via: person.via } } : {}),
        managesPeople: !!s && !!this.users && (s.all || [...s.grants.values()].some((g) => g.role === "operator" || g.role === "full")),
      });
      return;
    }
    if (req.method === "DELETE") {
      const token = this.sessionToken(req);
      if (token) {
        this.sessions.delete(token);
        if (this.persisted.delete(WitnessServer.hashToken(token))) this.savePersisted();
      }
      res.setHeader("Set-Cookie", `${this.sessionCookie}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
      this.json(res, 200, { ok: true });
      return;
    }
    if (req.method !== "POST") throw new HttpError(405, "Use POST to sign in or DELETE to sign out");
    const ip = this.clientAddress(req);
    const b = await this.body(req);
    if (!this.authRequired) {
      this.json(res, 200, { ok: true, required: false });
      return;
    }
    const tooMany = () => {
      res.setHeader("Retry-After", "600");
      this.json(res, 429, { error: "Too many failed sign-ins. Try again in 10 minutes." });
    };

    // Step 2 of a named-account sign-in: the authenticator code.
    if (typeof b.pending === "string") {
      const p = this.pendingMfa.get(b.pending);
      if (!p || p.expires < Date.now() || !this.users) { this.pendingMfa.delete(b.pending); this.json(res, 401, { error: "This sign-in has expired. Enter your password again." }); return; }
      if (this.throttled(ip, p.email)) { tooMany(); return; }
      const user = this.users.get(p.email);
      const secret = p.enrolSecret ?? user?.totpSecret;
      const step = secret ? verifyTotp(secret, String(b.code ?? "")) : null;
      // A code can be used once: replaying one seen over a shoulder fails.
      if (!user || user.disabled || !secret || step === null || (!p.enrolSecret && user.totpLastStep !== undefined && step <= user.totpLastStep)) {
        this.signInFailed(ip, p.email);
        if (++p.tries >= 5) this.pendingMfa.delete(b.pending);
        this.log(`[Auth] Wrong authenticator code for ${p.email} from ${ip}`);
        this.json(res, 401, { error: "That code is not right. Check the time on your phone and use the newest code." });
        return;
      }
      this.pendingMfa.delete(b.pending);
      this.users.put({ ...user, totpSecret: secret, totpLastStep: step, lastSignInAt: new Date().toISOString() });
      const scope = this.scopeForPerson(user.email, user.roles);
      if (!scope || !this.consoleVisible(scope).length) { this.json(res, 403, { error: "Your account has no role in any workspace here. Ask an administrator." }); return; }
      this.failedAccounts.delete(user.email);
      this.startSession(req, res, scope, { person: { email: user.email, via: "password", checked: Date.now() } });
      await this.sealSignIn(scope, user.email, p.enrolSecret ? "password and a newly set-up authenticator app" : "password and authenticator app", ip);
      this.log(`[Auth] ${user.email} signed in from ${ip}`);
      this.json(res, 200, { ok: true, person: { email: user.email }, workspaces: this.consoleVisible(scope).map((w) => w.id) });
      return;
    }

    // Step 1 of a named-account sign-in: email and password.
    if (typeof b.email === "string") {
      const email = normaliseEmail(b.email);
      if (this.throttled(ip, email)) { tooMany(); return; }
      const user = this.users?.get(email);
      // Same answer whether the account exists or not.
      if (!user || user.disabled || !user.passwordHash || !checkPassword(String(b.password ?? ""), user.passwordHash)) {
        this.signInFailed(ip, email);
        this.log(`[Auth] Failed password sign-in for ${email} from ${ip}`);
        this.json(res, 401, { error: "That email and password do not match an account" });
        return;
      }
      const pending = nodeCrypto.randomBytes(24).toString("base64url");
      if (this.pendingMfa.size > 10_000) this.pendingMfa.clear();
      if (user.totpSecret) {
        this.pendingMfa.set(pending, { email, expires: Date.now() + 5 * 60_000, tries: 0 });
        this.json(res, 200, { mfa: "code", pending });
      } else {
        // First sign-in: add Witness to an authenticator app, then prove it with a code.
        const secret = newTotpSecret();
        this.pendingMfa.set(pending, { email, enrolSecret: secret, expires: Date.now() + 10 * 60_000, tries: 0 });
        this.json(res, 200, { mfa: "setup", pending, secret, otpauth: otpauthUrl(secret, email) });
      }
      return;
    }

    // A shared access key.
    if (this.throttled(ip)) { tooMany(); return; }
    const scope = this.scopeForKey(typeof b.apiKey === "string" ? b.apiKey : undefined);
    if (scope && !this.consoleVisible(scope).length) {
      this.json(res, 403, { error: this.sharedSignIn ? "This is an agent key. Agent keys connect agents to Witness and cannot sign in to the console." : "Sign in as yourself. Shared keys are switched off for people here." });
      return;
    }
    if (!scope) {
      this.signInFailed(ip);
      this.log(`[Auth] Failed console sign-in from ${ip}`);
      this.json(res, 401, { error: this.sharedSignIn ? "That access key is not valid" : "That key is not valid. Shared keys are switched off: sign in as yourself." });
      return;
    }
    this.failedSignIns.delete(ip);
    const emergency = !this.sharedSignIn;
    this.startSession(req, res, scope, emergency ? { emergency } : {});
    if (emergency) {
      // The way in when company login is down. Every use is on the record.
      this.log(`[Auth] EMERGENCY admin key used to sign in from ${ip}`);
      await this.sealSignIn(scope, "emergency admin key", "the emergency admin key (shared sign-in is off)", ip);
    }
    this.json(res, 200, { ok: true, workspaces: this.consoleVisible(scope).map((w) => w.id), ...(emergency ? { emergency } : {}) });
  }

  /** Company login: send the browser to the provider, then take it back. */
  private async handleSso(p: string, url: URL, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const back = (error?: string) => {
      res.writeHead(302, { Location: `/console/${error ? `?signin_error=${encodeURIComponent(error)}` : ""}`, "Set-Cookie": "witness_sso=; HttpOnly; SameSite=Lax; Path=/api/sso; Max-Age=0" });
      res.end();
    };
    if (!this.oidc) throw new HttpError(404, "Company login is not set up on this server");
    if (p === "/api/sso/start") {
      const { url: to, state } = await this.oidc.start();
      const secure = this.options.secureCookies || req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
      // Lax, so it comes back with the provider's redirect; ties the reply to this browser.
      res.writeHead(302, { Location: to, "Set-Cookie": `witness_sso=${state}; HttpOnly; SameSite=Lax; Path=/api/sso; Max-Age=600${secure}`, "Cache-Control": "no-store" });
      res.end();
      return;
    }
    const ip = this.clientAddress(req);
    const state = url.searchParams.get("state") ?? "";
    const cookie = /(?:^|;\s*)witness_sso=([A-Za-z0-9_-]+)/.exec(req.headers.cookie ?? "")?.[1];
    if (url.searchParams.get("error")) { back(`The login service said: ${url.searchParams.get("error_description") ?? url.searchParams.get("error")}`); return; }
    if (!state || !cookie || state !== cookie) { back("This sign-in did not start in this browser. Try again."); return; }
    let person;
    try {
      person = await this.oidc.finish(url.searchParams.get("code") ?? "", state);
    } catch (err) {
      this.log(`[Auth] Company login failed from ${ip}: ${(err as Error).message}`);
      back((err as Error).message);
      return;
    }
    const scope = this.scopeForPerson(person.email, person.roles);
    if (!scope || !this.consoleVisible(scope).length) {
      this.log(`[Auth] ${person.email} signed in with company login but is in no Witness group`);
      back(`${person.email} is not in a group that gives access to Witness. Ask IT to add you.`);
      return;
    }
    this.startSession(req, res, scope, { person: { email: person.email, via: "sso", checked: Date.now() } });
    await this.sealSignIn(scope, person.email, `company login (${this.options.oidc!.label ?? "OpenID Connect"})`, ip);
    this.log(`[Auth] ${person.email} signed in with company login from ${ip}`);
    const cookies = res.getHeader("Set-Cookie");
    res.writeHead(302, { Location: "/console/", "Set-Cookie": [String(cookies), "witness_sso=; HttpOnly; SameSite=Lax; Path=/api/sso; Max-Age=0"] });
    res.end();
  }

  // ── People: invitations, password resets, roles and removal ───────────────

  /** Who may manage accounts: an administrator (everything) or a workspace operator (their workspaces only). */
  private peopleManager(scope: Scope): { all: boolean; manages: Set<string>; who: string } {
    if (!this.users) throw new HttpError(404, "Named accounts are not set up on this server");
    if (scope.all) return { all: true, manages: new Set(this.workspaces.keys()), who: scope.name ?? "the admin key" };
    const manages = new Set<string>();
    let who = "";
    for (const [id, g] of scope.grants) {
      if (g.role === "operator" || g.role === "full") { manages.add(id); who ||= g.name ?? ""; }
    }
    if (!manages.size) throw new HttpError(403, "Only an administrator or a workspace operator can manage people");
    return { all: false, manages, who: who || "an operator key" };
  }

  /** True when every role this account holds is inside what the manager controls. */
  private fullyManaged(u: UserRecord, m: { all: boolean; manages: Set<string> }): boolean {
    return m.all || Object.keys(u.roles).every((ws) => m.manages.has(ws));
  }

  private personView(u: UserRecord, m: { all: boolean; manages: Set<string> }) {
    const linkLive = !!u.invite && Date.parse(u.invite.expires) > Date.now();
    return {
      email: u.email,
      ...(u.name ? { name: u.name } : {}),
      roles: m.all ? u.roles : Object.fromEntries(Object.entries(u.roles).filter(([ws]) => m.manages.has(ws))),
      status: u.disabled ? "disabled" : !u.passwordHash ? (linkLive ? "invited" : "invitation expired") : "active",
      twoStep: !!u.totpSecret,
      ...(linkLive ? { link: { kind: u.invite!.kind, expires: u.invite!.expires } } : {}),
      canManage: this.fullyManaged(u, m),
      createdAt: u.createdAt,
      ...(u.invitedBy ? { invitedBy: u.invitedBy } : {}),
      ...(u.lastSignInAt ? { lastSignInAt: u.lastSignInAt } : {}),
    };
  }

  /** The address people open. Prefers the configured dashboard address over anything a request says. */
  private consoleOrigin(req?: http.IncomingMessage): string {
    try { if (this.options.dashboardUrl) return new URL(this.options.dashboardUrl).origin; } catch { /* fall through */ }
    if (!req) return "";
    const https = this.options.secureCookies || req.headers["x-forwarded-proto"] === "https";
    return `${https ? "https" : "http"}://${req.headers.host ?? "localhost"}`;
  }

  /** The token rides after the #, so it is never sent to a server log or a proxy. */
  private linkFor(origin: string, token: string): string {
    return `${origin}/console/#invite=${token}`;
  }

  /** Ends every sign-in of a person (except one cookie, when they are changing their own password or app). */
  private endSessionsOf(email: string, keep?: string): void {
    for (const [t, s] of this.sessions) if (s.person?.email === email && t !== keep) this.sessions.delete(t);
    const keepHash = keep ? WitnessServer.hashToken(keep) : undefined;
    let changed = false;
    for (const [hash, p] of this.persisted) if (p.email === email && hash !== keepHash) { this.persisted.delete(hash); changed = true; }
    if (changed) this.savePersisted();
  }

  /** Seal an access change into every workspace it touches. Never includes a link or a password. */
  private async sealPeople(workspaces: Iterable<string>, who: string, summary: string, ip: string): Promise<void> {
    const ids = new Set<string>();
    for (const ws of workspaces) {
      if (ws === "*") for (const id of this.workspaces.keys()) ids.add(id);
      else if (this.workspaces.has(ws)) ids.add(ws);
    }
    for (const id of ids) await this.workspaces.get(id)!.recordAccessChange(who, summary, ip).catch((e) => this.log(`[People] Could not seal a change in ${id}: ${e.message}`));
  }

  private async mailLink(to: string, kind: "invite" | "reset", link: string, by: string, expires: string): Promise<{ emailed: boolean; emailError?: string }> {
    if (!this.mailer) return { emailed: false };
    const hours = Math.max(1, Math.round((Date.parse(expires) - Date.now()) / 3_600_000));
    const lasts = hours >= 48 ? `${Math.round(hours / 24)} days` : hours === 1 ? "1 hour" : `${hours} hours`;
    const text = kind === "invite"
      ? `${by} has invited you to PegBit Witness.\n\nOpen this link to choose your password:\n\n${link}\n\nThe link works once and expires in ${lasts}. You will also be asked to add Witness to an authenticator app.\n\nIf you were not expecting this, you can ignore this email.`
      : `A password reset was requested for your PegBit Witness account.\n\nOpen this link to choose a new password:\n\n${link}\n\nThe link works once and expires in ${lasts}. Your authenticator app will be set up again.\n\nIf you did not ask for this, ignore this email and tell your administrator.`;
    try {
      await this.mailer({ to, subject: kind === "invite" ? "You have been invited to PegBit Witness" : "Reset your PegBit Witness password", text });
      return { emailed: true };
    } catch (err) {
      this.log(`[People] Could not email ${to}: ${(err as Error).message}`);
      // The reason never includes the mail password; it helps the administrator fix the settings.
      return { emailed: false, emailError: (err as Error).message };
    }
  }

  private async handlePeople(p: string, req: http.IncomingMessage, res: http.ServerResponse, scope: Scope): Promise<void> {
    const m = this.peopleManager(scope);
    const users = this.users!;
    const ip = this.clientAddress(req);

    if (req.method === "GET" && p === "/api/people") {
      const people = users.all().filter((u) => m.all || Object.keys(u.roles).some((ws) => m.manages.has(ws))).map((u) => this.personView(u, m));
      this.json(res, 200, { people, workspaces: [...m.manages], canGrantAdmin: m.all, emailSending: !!this.mailer, sharedSignIn: this.sharedSignIn, you: m.who });
      return;
    }
    if (req.method === "GET" && p === "/api/people/activity") {
      // Recent sign-ins and access changes, from the evidence of the workspaces this person manages.
      const rows: { at: string; workspace: string; who: string; kind: "sign-in" | "access" | "export"; summary: string; from?: string }[] = [];
      for (const w of this.workspaces.values()) {
        if (!m.manages.has(w.id)) continue;
        const total = w.count();
        const entries = total ? await w.store.range(Math.max(0, total - 3000), total - 1) : [];
        for (const e of entries) {
          if (e.operation !== "console_sign_in" && e.operation !== "access_changed" && e.operation !== "evidence_exported") continue;
          rows.push({ at: e.at, workspace: w.id, who: e.subjectId, kind: e.operation === "console_sign_in" ? "sign-in" : e.operation === "evidence_exported" ? "export" : "access", summary: e.summary, ...(typeof e.metadata?.from === "string" ? { from: e.metadata.from } : {}) });
        }
      }
      rows.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
      this.json(res, 200, { activity: rows.slice(0, 50) });
      return;
    }
    if (req.method !== "POST") throw new HttpError(405, "Use GET to list people or POST to change them");
    const b = await this.body(req);
    const email = normaliseEmail(b.email);
    const bad = emailProblem(email);
    if (bad) throw new HttpError(400, bad);
    const existing = users.get(email);
    const self = email === normaliseEmail(m.who);

    /** Roles a manager asked for, checked against what they may give. */
    const askedRoles = (): RoleGrants => {
      const problem = validRoles(b.roles);
      if (problem) throw new HttpError(400, problem);
      for (const [ws, role] of Object.entries(b.roles as RoleGrants)) {
        if (ws !== "*" && !this.workspaces.has(ws)) throw new HttpError(400, `There is no workspace ${ws}`);
        if (!m.all && (!m.manages.has(ws) || role === "admin")) throw new HttpError(403, `You can only give roles in ${[...m.manages].join(", ")}`);
      }
      return b.roles as RoleGrants;
    };
    const name = typeof b.name === "string" && b.name.trim() ? b.name.trim().slice(0, 120) : undefined;

    if (p === "/api/people/invite") {
      const roles = askedRoles();
      const merged: RoleGrants = { ...(existing?.roles ?? {}), ...roles };
      // Someone who already has a password just gains the roles. So does a pending account this
      // manager does not fully control: a fresh link for it would hand over roles elsewhere.
      if (existing && (existing.passwordHash || !this.fullyManaged(existing, m))) {
        users.put({ ...existing, ...(name && !existing.name ? { name } : {}), roles: merged });
        this.endSessionsOf(email);
        await this.sealPeople(Object.keys(roles), m.who, `${m.who} gave ${email} ${describeRoles(roles)}`, ip);
        this.json(res, 200, { ok: true, person: this.personView(users.get(email)!, m), alreadyHasAccount: true });
        return;
      }
      const { token, tokenHash } = newLinkToken();
      const expires = new Date(Date.now() + 7 * 24 * 3_600_000).toISOString();
      const display = name ?? existing?.name;
      users.put({
        email, ...(display ? { name: display } : {}), passwordHash: "", roles: merged,
        createdAt: existing?.createdAt ?? new Date().toISOString(), invitedBy: m.who,
        invite: { tokenHash, expires, kind: "invite", by: m.who },
      });
      const link = this.linkFor(this.consoleOrigin(req), token);
      const mailed = await this.mailLink(email, "invite", link, m.who, expires);
      await this.sealPeople(Object.keys(merged), m.who, `${m.who} invited ${email} as ${describeRoles(merged)}${mailed.emailed ? " (link emailed)" : ""}`, ip);
      this.log(`[People] ${m.who} invited ${email}`);
      this.json(res, 200, { ok: true, person: this.personView(users.get(email)!, m), link, expires, ...mailed });
      return;
    }

    if (!existing) throw new HttpError(404, `There is no account for ${email}`);

    if (p === "/api/people/test-email") {
      // Only to someone already on the list, so this cannot be used to send mail to strangers.
      if (!this.mailer) throw new HttpError(400, "Email sending is not set up. Set WITNESS_SMTP_URL and WITNESS_MAIL_FROM on the server.");
      if (!this.fullyManaged(existing, m) && !self) throw new HttpError(403, `${email} also has roles outside your workspaces.`);
      if (this.testMails.filter((t) => t > Date.now() - 600_000).length >= 5) throw new HttpError(429, "Wait a few minutes before sending more test emails.");
      this.testMails.push(Date.now());
      try {
        await this.mailer({ to: email, subject: "Test email from PegBit Witness", text: `This is a test email from PegBit Witness, sent by ${m.who}.\n\nIf you can read it, invitation and password reset links will arrive by email.` });
      } catch (err) {
        throw new HttpError(422, `The mail server did not accept it: ${(err as Error).message}`);
      }
      this.json(res, 200, { ok: true, sentTo: email });
      return;
    }

    if (p === "/api/people/roles") {
      if (self) throw new HttpError(400, "You cannot change your own roles. Ask another administrator.");
      const roles = askedRoles();
      const kept = m.all ? {} : Object.fromEntries(Object.entries(existing.roles).filter(([ws]) => !m.manages.has(ws)));
      const next: RoleGrants = { ...kept, ...roles };
      users.put({ ...existing, ...(name ? { name } : {}), roles: next });
      this.endSessionsOf(email);
      await this.sealPeople(new Set([...Object.keys(existing.roles), ...Object.keys(next)]), m.who, `${m.who} changed ${email} to ${describeRoles(next)}`, ip);
      this.json(res, 200, { ok: true, person: this.personView(users.get(email)!, m) });
      return;
    }

    if (p === "/api/people/remove") {
      if (self) throw new HttpError(400, "You cannot remove yourself. Ask another administrator.");
      const left = m.all ? {} : Object.fromEntries(Object.entries(existing.roles).filter(([ws]) => !m.manages.has(ws)));
      const partly = Object.keys(left).length > 0;
      if (partly) users.put({ ...existing, roles: left });
      else users.remove(email);
      this.endSessionsOf(email);
      await this.sealPeople(Object.keys(existing.roles), m.who, `${m.who} removed ${email}${partly ? " from this workspace" : ""}`, ip);
      this.log(`[People] ${m.who} removed ${email}`);
      this.json(res, 200, { ok: true, removed: !partly });
      return;
    }

    // The rest act on the whole account, so the manager must control all of it.
    if (!this.fullyManaged(existing, m)) throw new HttpError(403, `${email} also has roles outside your workspaces. Ask an administrator.`);

    if (p === "/api/people/disable" || p === "/api/people/enable") {
      const off = p.endsWith("/disable");
      if (self && off) throw new HttpError(400, "You cannot switch off your own account.");
      const { disabled: _d, ...rest } = existing;
      users.put(off ? { ...rest, disabled: true } : rest);
      if (off) this.endSessionsOf(email);
      await this.sealPeople(Object.keys(existing.roles), m.who, `${m.who} switched ${off ? "off" : "on"} the account of ${email}`, ip);
      this.json(res, 200, { ok: true, person: this.personView(users.get(email)!, m) });
      return;
    }

    if (p === "/api/people/reset") {
      if (existing.disabled) throw new HttpError(400, "This account is switched off. Switch it on first.");
      const kind = existing.passwordHash ? "reset" as const : "invite" as const;
      const { token, tokenHash } = newLinkToken();
      const expires = new Date(Date.now() + (kind === "reset" ? 24 : 7 * 24) * 3_600_000).toISOString();
      users.put({ ...existing, invite: { tokenHash, expires, kind, by: m.who } });
      const link = this.linkFor(this.consoleOrigin(req), token);
      const mailed = await this.mailLink(email, kind, link, m.who, expires);
      await this.sealPeople(Object.keys(existing.roles), m.who, `${m.who} made a ${kind === "reset" ? "password reset" : "new invitation"} link for ${email}${mailed.emailed ? " (link emailed)" : ""}`, ip);
      this.json(res, 200, { ok: true, person: this.personView(users.get(email)!, m), link, expires, kind, ...mailed });
      return;
    }
    throw new HttpError(404, "Not found");
  }

  /** "My account": a signed-in person managing their own password, authenticator app and sessions. */
  private async handleAccount(p: string, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const token = this.sessionToken(req);
    const s = token ? (this.sessions.get(token) ?? this.rehydrate(token)) : undefined;
    if (!token || !s || s.expires <= Date.now() || !this.stillAllowed(s) || !s.person || !this.users) {
      this.json(res, 401, { error: "Sign in required" });
      return;
    }
    if (s.person.via !== "password") {
      this.json(res, 400, { error: "You sign in with your company login, so your password and authenticator app are managed there." });
      return;
    }
    const user = this.users.get(s.person.email);
    if (!user || user.disabled) { this.json(res, 401, { error: "Sign in required" }); return; }
    const email = user.email;
    const ip = this.clientAddress(req);
    const seal = (summary: string) => this.sealPeople(Object.keys(user.roles), email, summary, ip);

    if (req.method === "GET" && p === "/api/account") {
      this.json(res, 200, {
        email, ...(user.name ? { name: user.name } : {}), roles: user.roles, twoStep: !!user.totpSecret,
        ...(user.lastSignInAt ? { lastSignInAt: user.lastSignInAt } : {}), signedInUntil: new Date(s.expires).toISOString(),
      });
      return;
    }
    if (req.method !== "POST") throw new HttpError(405, "Use GET to read your account or POST to change it");
    const b = await this.body(req, 16 * 1024);
    if (this.throttled(ip, email)) {
      res.setHeader("Retry-After", "600");
      this.json(res, 429, { error: "Too many wrong attempts. Try again in 10 minutes." });
      return;
    }
    const checkCurrent = (value: unknown) => {
      if (!checkPassword(String(value ?? ""), user.passwordHash)) {
        this.signInFailed(ip, email);
        this.log(`[Auth] Wrong password confirming a change to the account of ${email} from ${ip}`);
        throw new HttpError(401, "Your current password is not right");
      }
    };

    if (p === "/api/account/password") {
      checkCurrent(b.current);
      const next = String(b.password ?? "");
      const local = email.split("@")[0]!;
      const problem = passwordProblem(next)
        ?? (checkPassword(next, user.passwordHash) ? "Choose a password you have not used before" : null)
        ?? (local.length >= 4 && next.toLowerCase().includes(local) ? "Choose a password that does not contain your email name" : null);
      if (problem) throw new HttpError(400, problem);
      this.users.put({ ...user, passwordHash: hashPassword(next) });
      this.endSessionsOf(email, token);
      this.failedAccounts.delete(email);
      await seal(`${email} changed their password`);
      this.json(res, 200, { ok: true });
      return;
    }
    if (p === "/api/account/authenticator/start") {
      checkCurrent(b.current);
      const secret = newTotpSecret();
      if (this.pendingAuthenticator.size > 1000) this.pendingAuthenticator.clear();
      this.pendingAuthenticator.set(token, { secret, expires: Date.now() + 10 * 60_000, tries: 0 });
      this.json(res, 200, { ok: true, secret, otpauth: otpauthUrl(secret, email) });
      return;
    }
    if (p === "/api/account/authenticator/confirm") {
      const pend = this.pendingAuthenticator.get(token);
      if (!pend || pend.expires < Date.now()) { this.pendingAuthenticator.delete(token); throw new HttpError(400, "This set-up has expired. Start again."); }
      const step = verifyTotp(pend.secret, String(b.code ?? ""));
      if (step === null) {
        this.signInFailed(ip, email);
        if (++pend.tries >= 5) this.pendingAuthenticator.delete(token);
        throw new HttpError(401, "That code is not right. Check the time on your phone and use the newest code.");
      }
      this.pendingAuthenticator.delete(token);
      this.users.put({ ...user, totpSecret: pend.secret, totpLastStep: step });
      this.endSessionsOf(email, token);
      await seal(`${email} set up their authenticator app again`);
      this.json(res, 200, { ok: true });
      return;
    }
    if (p === "/api/account/sign-out-everywhere") {
      this.endSessionsOf(email);
      res.setHeader("Set-Cookie", `${this.sessionCookie}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
      await seal(`${email} signed out of every device`);
      this.json(res, 200, { ok: true });
      return;
    }
    throw new HttpError(404, "Not found");
  }

  /**
   * Using a one-time link, with no sign-in: look it up, then set a password.
   * Also "forgot my password", which only works when Witness can send email.
   */
  private async handleLink(p: string, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (req.method !== "POST") throw new HttpError(405, "Use POST");
    const ip = this.clientAddress(req);
    if (this.throttled(ip)) {
      res.setHeader("Retry-After", "600");
      this.json(res, 429, { error: "Too many attempts. Try again in 10 minutes." });
      return;
    }
    const b = await this.body(req, 16 * 1024);
    if (!this.users) throw new HttpError(404, "Named accounts are not set up on this server");

    if (p === "/api/password/forgot") {
      // Same answer whatever happens, so this cannot be used to find out who has an account.
      const email = normaliseEmail(b.email);
      const origin = this.consoleOrigin();
      const user = this.users.get(email);
      const recent = (this.forgotRequests.get(email) ?? []).filter((t) => t > Date.now() - 3_600_000);
      if (this.mailer && origin && user && !user.disabled && user.passwordHash && recent.length < 3) {
        if (this.forgotRequests.size > 10_000) this.forgotRequests.clear();
        this.forgotRequests.set(email, [...recent, Date.now()]);
        const { token, tokenHash } = newLinkToken();
        const expires = new Date(Date.now() + 3_600_000).toISOString();
        this.users.put({ ...user, invite: { tokenHash, expires, kind: "reset", by: email } });
        await this.mailLink(email, "reset", this.linkFor(origin, token), email, expires);
        await this.sealPeople(Object.keys(user.roles), email, `${email} asked for a password reset link by email`, ip);
      }
      this.json(res, 200, { ok: true });
      return;
    }

    const user = this.users.byLinkToken(typeof b.token === "string" ? b.token : "");
    if (!user) {
      this.signInFailed(ip);
      this.json(res, 404, { error: "This link is not valid any more. It may have been used already or expired. Ask your administrator for a new one." });
      return;
    }
    if (p === "/api/invite/check") {
      this.json(res, 200, { ok: true, email: user.email, ...(user.name ? { name: user.name } : {}), kind: user.invite!.kind, expires: user.invite!.expires, by: user.invite!.by });
      return;
    }
    if (p === "/api/invite/accept") {
      const password = String(b.password ?? "");
      const local = user.email.split("@")[0]!;
      const problem = passwordProblem(password) ?? (local.length >= 4 && password.toLowerCase().includes(local) ? "Choose a password that does not contain your email name" : null);
      if (problem) throw new HttpError(400, problem);
      const kind = user.invite!.kind;
      // The link is spent, and the authenticator app is set up afresh: a reset also covers a lost phone.
      const { invite: _i, totpSecret: _s, totpLastStep: _l, ...rest } = user;
      this.users.put({ ...rest, passwordHash: hashPassword(password) });
      this.endSessionsOf(user.email);
      this.failedAccounts.delete(user.email);
      await this.sealPeople(Object.keys(user.roles), user.email, `${user.email} ${kind === "invite" ? "accepted their invitation and chose a password" : "chose a new password with a reset link"}`, ip);
      this.log(`[People] ${user.email} ${kind === "invite" ? "accepted their invitation" : "reset their password"} from ${ip}`);
      // Carry straight on to the authenticator step, as after a password sign-in.
      const pending = nodeCrypto.randomBytes(24).toString("base64url");
      const secret = newTotpSecret();
      if (this.pendingMfa.size > 10_000) this.pendingMfa.clear();
      this.pendingMfa.set(pending, { email: user.email, enrolSecret: secret, expires: Date.now() + 10 * 60_000, tries: 0 });
      this.json(res, 200, { ok: true, email: user.email, mfa: "setup", pending, secret, otpauth: otpauthUrl(secret, user.email) });
      return;
    }
    throw new HttpError(404, "Not found");
  }

  // ── Routing ───────────────────────────────────────────────────────────────

  private json(res: http.ServerResponse, status: number, body: unknown): void {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  }

  private async body(req: http.IncomingMessage, limit = 5 * 1024 * 1024): Promise<any> {
    let raw = "";
    for await (const c of req) {
      raw += c;
      if (raw.length > limit) throw new HttpError(413, "Request body too large");
    }
    try { return raw ? JSON.parse(raw) : {}; } catch { throw new HttpError(400, "Body must be JSON"); }
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const origin = req.headers.origin;
    if (origin && (this.options.corsOrigins ?? []).includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Witness-Workspace");
    }
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    // Stop other sites framing the console to trick a click on Approve or Unfreeze.
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");
    if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

    const p = url.pathname;

    // Unauthenticated: liveness for container health checks, and signing in.
    if (req.method === "GET" && p === "/api/health") {
      this.json(res, 200, { ok: true, auth: this.authRequired ? "required" : "none" });
      return;
    }
    if (p === "/api/session") {
      await this.handleSession(req, res);
      return;
    }
    if (req.method === "GET" && (p === "/api/sso/start" || p === "/api/sso/callback")) {
      await this.handleSso(p, url, req, res);
      return;
    }
    if (p === "/api/invite/check" || p === "/api/invite/accept" || p === "/api/password/forgot") {
      await this.handleLink(p, req, res);
      return;
    }
    if (p === "/api/account" || p.startsWith("/api/account/")) {
      await this.handleAccount(p, req, res);
      return;
    }

    const isApi = p.startsWith("/api/") || p.startsWith("/v1/");
    if (!isApi) {
      if (req.method === "GET" && this.options.dashboardDir && (await this.serveStatic(p, res))) return;
      this.json(res, 404, { error: "Not found" });
      return;
    }

    // Slow down guessing of API keys too: 30 wrong keys per address per 10 minutes.
    const ip = this.clientAddress(req);
    const wrongKeys = (this.failedKeys.get(ip) ?? []).filter((t) => t > Date.now() - 600_000);
    if (wrongKeys.length >= 30) {
      res.setHeader("Retry-After", "600");
      this.json(res, 429, { error: "Too many wrong access keys. Try again in 10 minutes." });
      return;
    }
    const scope = this.scopeOf(req);
    if (scope && !this.presentedKey(req)) this.renewSession(req, res);
    if (!scope) {
      if (this.presentedKey(req)) {
        if (this.failedKeys.size > 10_000) this.failedKeys.clear();
        this.failedKeys.set(ip, [...wrongKeys, Date.now()]);
        this.log(`[Auth] Wrong API key from ${ip} on ${req.method} ${p}`);
      }
      this.json(res, 401, { error: "Sign in required: send an API key as a Bearer token or sign in at /api/session" });
      return;
    }
    const requested = url.searchParams.get("workspace") ?? (req.headers["x-witness-workspace"] as string | undefined);

    if (req.method === "GET" && p === "/api/workspaces") {
      const list = this.consoleVisible(scope);
      if (!list.length) throw new HttpError(403, "Agent keys cannot use the console API");
      this.json(res, 200, {
        admin: scope.all,
        workspaces: await Promise.all(list.map(async (w) => {
          const g = this.grantFor(scope, w);
          return { ...(await w.summary()), role: scope.all ? "admin" : g.role === "full" ? "operator" : g.role, ...(g.name ? { keyName: g.name } : {}) };
        })),
      });
      return;
    }

    if (p === "/api/people" || p.startsWith("/api/people/")) {
      await this.handlePeople(p, req, res, scope);
      return;
    }

    // The tool gateway names its workspace in the body as well.
    if (p.startsWith("/v1/")) {
      const b = await this.body(req, p === "/v1/import" ? 50 * 1024 * 1024 : undefined);
      const w = this.pick(scope, b.workspace ?? requested);
      const grant = this.grantFor(scope, w);
      // Imports are an operator's job; the guard routes are for agents.
      if (p === "/v1/import") this.requireRole(grant, "operator", "import records");
      else this.requireRole(grant, "agent", "use the agent gateway");
      await this.handleGateway(p, req, res, w, b, grant);
      return;
    }

    const w = this.pick(scope, requested);
    await this.handleWorkspace(p, url, req, res, w, scope);
  }

  private async handleWorkspace(p: string, url: URL, req: http.IncomingMessage, res: http.ServerResponse, w: Workspace, scope: Scope): Promise<void> {
    const grant = this.grantFor(scope, w);
    const fallbackReport = p === "/api/provider-fallback" && req.method === "POST" && grant.role === "agent";
    if (grant.role === "agent" && !fallbackReport) throw new HttpError(403, "This is an agent key; it can only use the gateway and report a direct-provider fallback");
    // A lookup is a read, sent as POST so the person searched for never appears in a URL or access log.
    if (req.method !== "GET" && p !== "/api/personal-data/lookup" && !fallbackReport) {
      const approverAction = /^\/api\/approvals\/[^/]+$/.test(p) || /^\/api\/agents\/[^/]+\/freeze$/.test(p) || p === "/api/watch/feedback";
      this.requireRole(grant, approverAction ? "approver" : "operator", approverAction ? "approve, deny, freeze or review flagged actions" : "change this workspace");
    }
    if (req.method === "POST" && p === "/api/provider-fallback") {
      if (grant.role !== "agent") throw new HttpError(403, "Only an agent key may report its own provider fallback");
      const body = await this.body(req);
      const evidence = await w.reportProviderFallback(body, grant.name ?? "agent_client");
      this.json(res, 202, { ok: true, ...evidence });
      return;
    }
    if (p === "/api/update" || p === "/api/update/check") {
      // Whether a newer Witness exists. Only people who can act on it (operators and administrators) see it.
      this.requireRole(grant, "operator", "see whether an update is available");
      const status = p === "/api/update/check" && req.method === "POST" ? await this.updates.checkNow() : this.updates.status();
      this.json(res, 200, status);
      return;
    }
    if (req.method === "GET" && p === "/api/status") {
      const anchors = await w.readAnchors();
      this.json(res, 200, {
        ok: true,
        product: "PegBit Witness Server",
        version: versionLabel(),
        workspace: w.id,
        workspaceName: w.name,
        workspaces: this.visible(scope).map((x) => ({ id: x.id, name: x.name })),
        count: w.count(),
        anchors: anchors.length,
        lastAnchor: anchors[anchors.length - 1]?.receipt ?? null,
        receiptCopies: w.receiptCopyStatus(anchors.length),
        lastEntryAt: (await w.store.range(Math.max(0, w.count() - 1), w.count() - 1))[0]?.at ?? null,
        agentsLastSeen: w.agentsLastSeen(),
        proxy: w.proxyConfig ? { port: w.proxyPort ?? w.proxyConfig.port, upstream: w.proxyConfig.upstream, failMode: "closed" } : null,
        frozenAgents: Object.fromEntries(w.guard.frozenAgents()),
        pendingApprovals: w.pendingApprovals().length,
        alertDestinations: w.alerts.names(),
        policyVersion: w.policyVersion,
        policyFileIgnored: w.policyFileIgnored,
        ...w.monitorStatus(),
        subscribers: w.subscriberCount(),
      });
      return;
    }
    if (req.method === "GET" && p === "/api/export/bundle") {
      // The whole evidence chain and its timestamp receipts in ONE file, so they cannot be separated on the way
      // to an auditor. Anyone who can open the console may export; the export itself is sealed in the evidence.
      await w.anchorNow().catch(() => null); // cover the newest entries when the time authority can be reached
      await w.recordExport(this.actor(grant, null, "a console user"), this.clientAddress(req));
      const entries = await w.readChain();
      const anchors = await w.readAnchors();
      const bundle = makeBundle({ entries, anchors, product: versionLabel(), workspace: w.id });
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store", "Content-Disposition": `attachment; filename="witness-evidence-bundle-${w.id.replace(/[^A-Za-z0-9_-]/g, "")}-${stamp}.json"` });
      res.end(JSON.stringify(bundle));
      return;
    }
    if (req.method === "GET" && p === "/api/chain") {
      // Paged: the latest `limit` entries, or `limit` entries before entry `before`.
      const total = w.count();
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit") ?? 5000) || 5000, 1), 20000);
      const before = url.searchParams.has("before") ? Number(url.searchParams.get("before")) : total;
      const chain = await w.store.range(Math.max(0, before - limit), before - 1);
      this.json(res, 200, { ok: true, count: total, total, chain, from: chain[0]?.seal.seq ?? null });
      return;
    }
    if (req.method === "GET" && p === "/api/anchors") {
      this.json(res, 200, { ok: true, anchors: await w.readAnchors() });
      return;
    }
    if (req.method === "GET" && p === "/api/verify") {
      this.json(res, 200, await w.verify());
      return;
    }
    if (req.method === "GET" && p === "/api/policy") {
      this.json(res, 200, w.publicPolicy());
      return;
    }
    if (req.method === "PUT" && p === "/api/policy") {
      const b = await this.body(req);
      if (!b.policy || typeof b.policy !== "object" || Array.isArray(b.policy)) throw new HttpError(400, "Send the new policy as { policy, reason }");
      const result = await w.updatePolicy(b.policy, this.actor(grant, b.actor, ""), String(b.reason ?? ""));
      this.json(res, 200, { ok: true, ...result, policy: w.publicPolicy() });
      return;
    }
    if (req.method === "GET" && p === "/api/policy/history") {
      // Without the policies themselves: decoy values must never leave the server.
      const history = (await w.policyHistory()).map(({ policy: _p, ...meta }) => meta);
      this.json(res, 200, { versions: history });
      return;
    }
    if (req.method === "POST" && p === "/api/personal-data/lookup") {
      const b = await this.body(req);
      this.json(res, 200, await w.personalDataLookup(String(b.value ?? ""), this.actor(grant, b.by, "")));
      return;
    }
    if (req.method === "GET" && p === "/api/watch/review") {
      this.json(res, 200, await w.watchReview());
      return;
    }
    if (req.method === "POST" && p === "/api/watch/feedback") {
      const b = await this.body(req);
      if (!Number.isInteger(b.seq)) throw new HttpError(400, "Send { seq, label, note } with the entry's sequence number");
      const evidence = await w.recordFeedback(b.seq, b.label, this.actor(grant, b.by, ""), String(b.note ?? ""));
      this.json(res, 200, { ok: true, evidence });
      return;
    }
    if (req.method === "POST" && p === "/api/watch/apply") {
      const b = await this.body(req);
      const result = await w.applySuggestions(b.ids, this.actor(grant, b.actor, ""), String(b.reason ?? ""));
      this.json(res, 200, { ok: true, ...result, policy: w.publicPolicy() });
      return;
    }
    if (req.method === "GET" && p === "/api/report.pdf") {
      const pdf = await buildAuditorReport(w, {
        from: url.searchParams.get("from") ?? undefined,
        to: url.searchParams.get("to") ?? undefined,
      });
      res.writeHead(200, {
        "Content-Type": "application/pdf",
        "Content-Disposition": `attachment; filename="witness-audit-report-${w.id}-${new Date().toISOString().slice(0, 10)}.pdf"`,
        "Cache-Control": "no-store",
      });
      res.end(pdf);
      return;
    }
    if (req.method === "GET" && p === "/api/agents") {
      this.json(res, 200, { agents: w.policy.agents, frozen: Object.fromEntries(w.guard.frozenAgents()) });
      return;
    }
    if (req.method === "GET" && p === "/api/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
      await w.subscribe(res);
      const ping = setInterval(() => res.write(": ping\n\n"), 20000);
      req.on("close", () => { clearInterval(ping); w.unsubscribe(res); });
      return;
    }
    if (req.method === "GET" && p === "/api/approvals") {
      this.json(res, 200, { approvals: w.pendingApprovals() });
      return;
    }
    const approvalMatch = /^\/api\/approvals\/([^/]+)$/.exec(p);
    if (req.method === "POST" && approvalMatch) {
      const b = await this.body(req);
      const approverId = this.actor(grant, b.approverId, "");
      if (!approverId) throw new HttpError(400, "approverId is required: every decision is recorded with the person who made it");
      // Only a name the server vouches for (a named key, or a person signed in as themselves) counts towards two-person approval.
      const r = await w.resolveApproval(decodeURIComponent(approvalMatch[1]!), b.approved === true, approverId, !!grant.name);
      if (!r.found) { this.json(res, 404, { error: "No pending approval with that id (it may have timed out)" }); return; }
      if (r.error) { this.json(res, 409, { error: r.error }); return; }
      this.json(res, 200, { ok: true, done: r.done, ...(r.waitingFor ? { waitingFor: r.waitingFor } : {}) });
      return;
    }
    if (req.method === "POST" && p === "/api/alerts/test") {
      const test: WitnessAlert = {
        id: `test_${Date.now()}`,
        at: new Date().toISOString(),
        severity: "warning",
        title: "PegBit Witness test alert",
        detail: "If you can read this, alert delivery from Witness to this destination works.",
        operation: "alert_test",
        agentId: "witness_server",
        sessionId: "alert_test",
        tenantId: w.policy.tenantId,
        riskScore: 0,
        findings: [],
        evidence: { seq: -1, hash: "none" },
        ...(this.options.dashboardUrl ? { dashboardUrl: this.options.dashboardUrl } : {}),
      };
      this.json(res, 200, { results: await w.alerts.send(test) });
      return;
    }
    if (req.method === "POST" && p === "/api/anchor") {
      this.json(res, 200, { ok: true, anchor: await w.anchorNow() });
      return;
    }
    const freeze = /^\/api\/agents\/([^/]+)\/(freeze|unfreeze)$/.exec(p);
    if (req.method === "POST" && freeze) {
      const b = await this.body(req);
      const agentId = decodeURIComponent(freeze[1]!);
      const entry = freeze[2] === "freeze"
        ? await w.guard.freeze(agentId, `${b.reason ?? "Frozen from the console"}${grant.name ? ` (by ${grant.name})` : ""}`)
        : await w.guard.unfreeze(agentId, this.actor(grant, b.operatorId, "console_operator"));
      this.json(res, 200, { ok: true, frozen: Object.fromEntries(w.guard.frozenAgents()), evidence: { seq: entry.seal.seq, hash: entry.seal.hash } });
      return;
    }
    this.json(res, 404, { error: "Not found" });
  }

  private async handleGateway(p: string, req: http.IncomingMessage, res: http.ServerResponse, w: Workspace, b: any, grant: Grant): Promise<void> {
    if (req.method !== "POST") throw new HttpError(405, "Use POST");
    // Every guard record names who acted and in which session; refuse rather than seal a nameless entry.
    if (p.startsWith("/v1/guard/")) {
      const need = p === "/v1/guard/ingest" ? ["agentId", "sessionId"] : ["agentId", "sessionId", "tool"];
      const missing = need.filter((k) => typeof b[k] !== "string" || !b[k].trim());
      if (missing.length) throw new HttpError(400, `Missing or empty: ${missing.join(", ")}`);
      if (!agentNameAllowed(grant.agents, b.agentId)) {
        const { verdict, record } = await w.guard.refuseIdentity({ keyName: grant.name ?? "agent key", claimed: b.agentId, sessionId: b.sessionId, ...(typeof b.tool === "string" ? { tool: b.tool } : {}) });
        this.json(res, 403, { allowed: false, error: "This Witness key does not belong to that agent", verdict, evidence: { seq: record.seal.seq, hash: record.seal.hash } });
        return;
      }
    }
    if (p === "/v1/guard/ingest") {
      const { scan, record } = await w.guard.ingest(String(b.text ?? ""), {
        agentId: b.agentId, sessionId: b.sessionId, source: (b.source ?? "document") as ContentSource, origin: b.origin ?? "unknown", trusted: w.guard.acceptTrustClaim(b.sessionId, (b.source ?? "document") as ContentSource, b.trusted),
      });
      this.json(res, 200, { scan, sessionTrust: w.guard.sessionTrust(b.sessionId), evidence: { seq: record.seal.seq, hash: record.seal.hash } });
      return;
    }
    if (p === "/v1/guard/decide") {
      try {
        const verdict = await w.guard.decide(b.agentId, b.sessionId, b.tool, b.args);
        this.json(res, 200, { allowed: true, verdict });
      } catch (err) {
        if (!(err instanceof WitnessBlockedError)) throw err;
        this.json(res, 403, { allowed: false, verdict: err.verdict, evidence: err.record ? { seq: err.record.seal.seq, hash: err.record.seal.hash } : undefined });
      }
      return;
    }
    if (p === "/v1/guard/result") {
      const entry = await w.guard.recordResult({
        agentId: b.agentId, sessionId: b.sessionId, tool: b.tool, ok: b.ok !== false,
        inputHash: b.inputHash, outputHash: b.outputHash, latencyMs: b.latencyMs, error: b.error,
      });
      this.json(res, 200, { evidence: { seq: entry.seal.seq, hash: entry.seal.hash } });
      return;
    }
    if (p === "/v1/import") {
      const result = await w.importRecords(String(b.source ?? ""), b.records, this.actor(grant, b.importedBy, "api"));
      this.json(res, 200, { ok: true, workspace: w.id, ...result });
      return;
    }
    this.json(res, 404, { error: "Not found" });
  }

  private clientAddress(req: http.IncomingMessage): string {
    const forwarded = this.options.trustProxy ? String(req.headers["x-forwarded-for"] ?? "").split(",").map((s) => s.trim()).filter(Boolean).pop() : undefined;
    return forwarded ?? req.socket.remoteAddress ?? "unknown";
  }

  /** Serves the built console so one address gives the UI and the API. */
  private async serveStatic(urlPath: string, res: http.ServerResponse): Promise<boolean> {
    // The console loads its own files by relative path, so it lives at /console/.
    if (urlPath === "/" || urlPath === "/dashboard" || urlPath === "/console") {
      res.writeHead(302, { Location: "/console/" });
      res.end();
      return true;
    }
    const root = path.resolve(this.options.dashboardDir!);
    const aliases: Record<string, string> = { "/verifier": "verifier.html", "/brief": "brief.html", "/open-source": "open-source.html", "/security": "security.html" };
    const rel = aliases[urlPath] ?? decodeURIComponent(urlPath).replace(/^\/+/, "");
    // Only the console and the read-only pages. The classic dashboard renders
    // evidence text as HTML and must never be served next to live data.
    const servable = /^(console\/|verifier(\.html|\/)|brief(\.html|\/)|open-source(\.html|\/)|security(\.html|\/))/;
    if (!servable.test(rel)) return false;
    let file = path.resolve(root, rel);
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
    if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return false;
    const types: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".jsonl": "text/plain; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png" };
    // no-cache: browsers revalidate, so an updated console is never served stale.
    res.writeHead(200, { "Content-Type": types[path.extname(file)] ?? "application/octet-stream", "Cache-Control": "no-cache" });
    res.end(await fsp.readFile(file));
    return true;
  }
}

function requireOpt<T>(v: T | undefined, name: string): T {
  if (v === undefined) throw new Error(`WitnessServer needs ${name} (or a workspaces list)`);
  return v;
}
