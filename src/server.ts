/**
 * PegBit Witness — Server
 *
 * One process that customers run beside their AI systems:
 *
 *   - Tool gateway (HTTP): agents in any language ask the guard before each
 *     tool call and report what they read. Same guard, same record.
 *   - Model gateway: the guarded, fail-closed proxy in front of OpenAI or
 *     Anthropic, sharing the guard, so injection seen in one path taints the
 *     session in the other.
 *   - Live feed for the dashboard (SSE), chain verification, and a real kill
 *     switch: freezing an agent here blocks its next tool call everywhere.
 *   - Automatic anchoring: every interval, new entries are batched into a
 *     Merkle tree and timestamped by a public RFC 3161 authority. Receipts are
 *     themselves chained, so a deleted receipt is visible too.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import nodeCrypto from "node:crypto";
import { canonical, record, sha256 } from "./audit.ts";
import { AlertDispatcher, destinationFromConfig, type AlertDestinationConfig, type WitnessAlert } from "./alerts.ts";
import { anchorBatch, HttpRFC3161Client, LocalMockTSA, verifyAnchorReceipt, type AnchorReceipt, type TimestampAuthorityClient } from "./anchor.ts";
import type { SealedEntry } from "./contract.ts";
import { DEFAULT_PROTECTED_RESOURCES, WitnessBlockedError, WitnessGuard, type AgentPolicy, type ApprovalRequest, type ContentSource, type ProtectedResource, type ToolPolicy } from "./guard.ts";
import { WitnessProxy } from "./proxy.ts";
import { FileAppendSink } from "./storage.ts";
import { verifyStreamingEvidenceFile } from "./verifier.ts";

export interface WitnessPolicyFile {
  readonly tenantId: string;
  readonly systemId?: string;
  readonly tools: Record<string, ToolPolicy>;
  readonly agents: Record<string, AgentPolicy>;
  readonly decoys?: string[];
  readonly untrustedSensitiveAction?: "review" | "block";
  /** Extra resources no agent may change, added to the built-in list. */
  readonly protectedResources?: ProtectedResource[];
  readonly escalation?: { maxViolations: number; windowSec: number };
  readonly baseline?: { warmup: number; action: "review" | "flag" };
  /** Policy for tools not listed in `tools` (otherwise they are blocked). */
  readonly defaultTool?: ToolPolicy;
}

export interface WitnessServerOptions {
  readonly dataDir: string;
  readonly policy: WitnessPolicyFile;
  /** Dashboard API, tool gateway and live feed. Default 3001. */
  readonly port?: number;
  /** Model gateway. Omit to run without one. */
  readonly proxy?: { readonly port: number; readonly upstream: string };
  /** Interface to listen on. Default 127.0.0.1; use 0.0.0.0 in a container. */
  readonly host?: string;
  /** Folder holding the built dashboard (dist/). When set, the server serves it at /. */
  readonly dashboardDir?: string;
  /** Seconds between anchoring runs. 0 disables. Default 60. */
  readonly anchorIntervalSec?: number;
  /** RFC 3161 endpoint. Default DigiCert's public TSA. */
  readonly tsaUrl?: string;
  /** Use the local mock TSA instead of a public one (offline development only). */
  readonly offlineTsa?: boolean;
  /**
   * Seconds a "review" decision waits for a person to approve or deny it from
   * the dashboard before it is refused. Default 120.
   */
  readonly approvalTimeoutSec?: number;
  /** Where security alerts are delivered (Slack, Teams, Splunk, syslog/CEF, webhook, file). */
  readonly alerts?: readonly AlertDestinationConfig[];
  /** Link included in alerts so responders can open the dashboard. */
  readonly dashboardUrl?: string;
  /**
   * When set, every endpoint except /api/health requires the key, sent as
   * `Authorization: Bearer <key>` or exchanged at POST /api/session for an
   * HttpOnly session cookie (how the dashboard signs in).
   */
  readonly apiKey?: string;
  /**
   * Browser origins allowed to call the API from another site (CORS). Empty by
   * default: the dashboard is served by this server, so it needs none, and a
   * wildcard would let any website a user visits drive the API.
   */
  readonly corsOrigins?: readonly string[];
  /** Mark the session cookie Secure (set when the console is served over HTTPS). */
  readonly secureCookies?: boolean;
  readonly log?: (line: string) => void;
}

export interface AnchorRecord {
  readonly receipt: AnchorReceipt;
  /** Hash of the previous AnchorRecord line, or "genesis". */
  readonly prevRecordHash: string;
  readonly recordHash: string;
  /** False when the receipt came from the local mock TSA. */
  readonly publicTsa: boolean;
}

/** A sensitive action waiting for a person's decision. */
export interface PendingApproval {
  readonly id: string;
  readonly agentId: string;
  readonly sessionId: string;
  readonly tool: string;
  readonly args: unknown;
  readonly riskScore: number;
  readonly reasons: readonly string[];
  readonly requestedAt: string;
  readonly expiresAt: string;
}

/** Built-in protected resources, this server's own data folder, and the policy's additions. */
function protectedFor(o: WitnessServerOptions): ProtectedResource[] {
  return [
    ...DEFAULT_PROTECTED_RESOURCES,
    { pattern: path.resolve(o.dataDir).replace(/\\/g, "/"), kind: "witness" },
    ...(o.policy.protectedResources ?? []),
  ];
}

export class WitnessServer {
  readonly evidencePath: string;
  readonly anchorsPath: string;
  readonly sink: FileAppendSink;
  readonly guard: WitnessGuard;
  readonly alerts: AlertDispatcher;
  private readonly options: WitnessServerOptions;
  private readonly clients = new Set<http.ServerResponse>();
  private server: http.Server | null = null;
  private proxy: WitnessProxy | null = null;
  private anchorTimer: NodeJS.Timeout | null = null;
  private anchoring = false;
  private readonly emitted = new Set<string>();
  /** Dashboard sign-in sessions: token → expiry (ms). */
  private readonly sessions = new Map<string, number>();
  /** Failed sign-in times per client address, for throttling. */
  private readonly failedSignIns = new Map<string, number[]>();
  private readonly approvals = new Map<string, { approval: PendingApproval; settle: (answer: { approved: boolean; approverId: string }) => void }>();
  private readonly log: (line: string) => void;

  constructor(options: WitnessServerOptions) {
    this.options = options;
    this.log = options.log ?? ((l) => console.log(l));
    fs.mkdirSync(options.dataDir, { recursive: true });
    this.evidencePath = path.join(options.dataDir, "evidence.jsonl");
    this.anchorsPath = path.join(options.dataDir, "anchors.jsonl");
    this.sink = new FileAppendSink({ filePath: this.evidencePath });
    this.alerts = new AlertDispatcher({
      destinations: (options.alerts ?? []).map(destinationFromConfig),
      dashboardUrl: options.dashboardUrl,
      log: this.log,
    });
    this.guard = new WitnessGuard({
      sink: this.sink,
      tenantId: options.policy.tenantId,
      systemId: options.policy.systemId,
      tools: options.policy.tools,
      agents: options.policy.agents,
      decoys: options.policy.decoys,
      untrustedSensitiveAction: options.policy.untrustedSensitiveAction,
      defaultTool: options.policy.defaultTool,
      protectedResources: protectedFor(options),
      escalation: options.policy.escalation,
      baseline: options.policy.baseline,
      approver: (request) => this.requestApproval(request),
      onEvent: (e) => this.onSealed(e),
    });
  }

  async start(): Promise<{ port: number; proxyPort?: number }> {
    await this.sink.init();
    // A restart must not lift a freeze or forget what normal looks like.
    this.guard.restore(await this.readChain());
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        if (!res.headersSent) this.json(res, 500, { error: err instanceof Error ? err.message : String(err) });
      });
    });
    const port = await new Promise<number>((resolve, reject) => {
      this.server!.on("error", reject);
      this.server!.listen(this.options.port ?? 3001, this.options.host ?? "127.0.0.1", () => resolve((this.server!.address() as { port: number }).port));
    });

    let proxyPort: number | undefined;
    if (this.options.proxy) {
      this.proxy = new WitnessProxy({
        sink: this.sink,
        upstreamBaseUrl: this.options.proxy.upstream,
        guard: this.guard,
        failMode: "closed",
        // With a key set, agents must present it, so nobody can act or get frozen under another agent's name.
        ...(this.options.apiKey ? { gatewayKey: this.options.apiKey } : {}),
        defaultTenantId: this.options.policy.tenantId,
        defaultSystemId: this.options.policy.systemId,
        onSealed: (e) => this.onSealed(e),
      });
      proxyPort = (await this.proxy.listen(this.options.proxy.port, this.options.host ?? "127.0.0.1")).port;
    }

    const interval = this.options.anchorIntervalSec ?? 60;
    if (interval > 0) {
      this.anchorTimer = setInterval(() => void this.anchorNow().catch((e) => this.log(`[Anchor] ${e.message}`)), interval * 1000);
      this.anchorTimer.unref();
    }
    return { port, proxyPort };
  }

  async stop(): Promise<void> {
    if (this.anchorTimer) clearInterval(this.anchorTimer);
    for (const c of this.clients) c.end();
    await this.proxy?.close();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  /** Anchor every entry not yet covered by a receipt. Returns null when there is nothing new. */
  async anchorNow(): Promise<AnchorRecord | null> {
    if (this.anchoring) return null;
    this.anchoring = true;
    try {
      const anchors = await this.readAnchors();
      const last = anchors[anchors.length - 1];
      const fromSeq = last ? last.receipt.lastSeq + 1 : 0;
      const entries = (await this.readChain()).filter((e) => e.seal.seq >= fromSeq);
      if (entries.length === 0) return null;

      let tsa: TimestampAuthorityClient = this.options.offlineTsa
        ? new LocalMockTSA("PegBit Local Dev TSA (mock)")
        : new HttpRFC3161Client(this.options.tsaUrl ?? "http://timestamp.digicert.com", "DigiCert Public TSA (RFC 3161)");
      let publicTsa = !this.options.offlineTsa;
      const batchId = `batch_${String(fromSeq).padStart(6, "0")}_${entries[entries.length - 1]!.seal.seq}`;
      let anchored;
      try {
        anchored = await anchorBatch(batchId, entries, tsa);
      } catch (err) {
        // Never lose an anchoring run: fall back, and say so on the receipt.
        this.log(`[Anchor] Public TSA failed (${err instanceof Error ? err.message : err}); using local mock for this batch`);
        tsa = new LocalMockTSA("PegBit Local Dev TSA (mock, public TSA unreachable)");
        publicTsa = false;
        anchored = await anchorBatch(batchId, entries, tsa);
      }

      const prevRecordHash = last ? last.recordHash : "genesis";
      const recordHash = await sha256(canonical({ receipt: anchored.receipt, prevRecordHash, publicTsa }));
      const rec: AnchorRecord = { receipt: anchored.receipt, prevRecordHash, recordHash, publicTsa };
      await fsp.appendFile(this.anchorsPath, JSON.stringify(rec) + "\n", "utf-8");
      this.broadcast({ type: "anchor", anchor: rec });
      this.log(`[Anchor] Seq ${anchored.receipt.firstSeq}-${anchored.receipt.lastSeq} timestamped by ${anchored.receipt.tsaAuthority}`);
      return rec;
    } finally {
      this.anchoring = false;
    }
  }

  /** Verify the chain and every anchor receipt against the entries it covers. */
  async verify() {
    const chainReport = fs.existsSync(this.evidencePath)
      ? await verifyStreamingEvidenceFile(this.evidencePath)
      : { ok: true, totalEntries: 0, firstSeq: null, lastSeq: null, verifiedAt: new Date().toISOString() };
    const chain = await this.readChain();
    const anchors = await this.readAnchors();
    const anchorResults: { batchId: string; ok: boolean; reason?: string; publicTsa: boolean }[] = [];
    let prev = "genesis";
    for (const a of anchors) {
      const linkOk = a.prevRecordHash === prev && a.recordHash === (await sha256(canonical({ receipt: a.receipt, prevRecordHash: a.prevRecordHash, publicTsa: a.publicTsa })));
      const covered = chain.filter((e) => e.seal.seq >= a.receipt.firstSeq && e.seal.seq <= a.receipt.lastSeq);
      const check = linkOk ? await verifyAnchorReceipt(a.receipt, covered) : { ok: false, reason: "Anchor receipt chain broken: a receipt was removed or edited" };
      anchorResults.push({ batchId: a.receipt.batchId, ok: check.ok, reason: check.reason, publicTsa: a.publicTsa });
      prev = a.recordHash;
    }
    const lastAnchored = anchors.length ? anchors[anchors.length - 1]!.receipt.lastSeq : -1;
    return {
      ok: chainReport.ok && anchorResults.every((r) => r.ok),
      chain: chainReport,
      anchors: anchorResults,
      unanchoredEntries: chain.filter((e) => e.seal.seq > lastAnchored).length,
    };
  }

  async readChain(): Promise<SealedEntry[]> {
    if (!fs.existsSync(this.evidencePath)) return [];
    const raw = await fsp.readFile(this.evidencePath, "utf-8");
    return raw.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as SealedEntry);
  }

  async readAnchors(): Promise<AnchorRecord[]> {
    if (!fs.existsSync(this.anchorsPath)) return [];
    const raw = await fsp.readFile(this.anchorsPath, "utf-8");
    return raw.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as AnchorRecord);
  }

  /** Sensitive actions currently waiting for a person. */
  pendingApprovals(): PendingApproval[] {
    return [...this.approvals.values()].map((a) => a.approval);
  }

  /** Record a person's decision on a pending action. Returns false if it no longer exists. */
  resolveApproval(id: string, approved: boolean, approverId: string): boolean {
    const pending = this.approvals.get(id);
    if (!pending) return false;
    pending.settle({ approved, approverId });
    return true;
  }

  /**
   * The guard's approver: seal that a person was asked, show the request on
   * the dashboard, and wait for Approve or Deny. No answer in time is a refusal.
   */
  private async requestApproval(request: ApprovalRequest): Promise<{ approved: boolean; approverId: string }> {
    const timeoutSec = this.options.approvalTimeoutSec ?? 120;
    const now = Date.now();
    const approval: PendingApproval = {
      id: nodeCrypto.randomUUID(),
      agentId: request.agentId,
      sessionId: request.sessionId,
      tool: request.tool,
      args: request.args,
      riskScore: request.verdict.riskScore,
      reasons: request.verdict.findings.map((f) => f.description),
      requestedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutSec * 1000).toISOString(),
    };

    const asked = await record(this.sink, {
      traceId: request.sessionId,
      at: approval.requestedAt,
      subjectId: request.agentId,
      tenantId: this.options.policy.tenantId,
      ...(this.options.policy.systemId ? { systemId: this.options.policy.systemId } : {}),
      operation: "approval_requested",
      summary: `Human approval requested: ${request.agentId} → ${request.tool} (${approval.reasons[0] ?? "policy"})`,
      outcome: "flagged",
      provider: "witness_guard",
      payloadProof: { inputHash: await sha256(canonical(request.args ?? null)), outputHash: "" },
      actionMetadata: { toolName: request.tool },
      security: request.verdict,
    });
    this.onSealed(asked);

    const answer = await new Promise<{ approved: boolean; approverId: string }>((resolve) => {
      const settle = (a: { approved: boolean; approverId: string }) => {
        clearTimeout(timer);
        this.approvals.delete(approval.id);
        resolve(a);
      };
      const timer = setTimeout(() => settle({ approved: false, approverId: `no response within ${timeoutSec}s` }), timeoutSec * 1000);
      this.approvals.set(approval.id, { approval, settle });
      this.broadcast({ type: "approval_request", approval });
    });
    this.broadcast({ type: "approval_resolved", id: approval.id, ...answer });
    return answer;
  }

  private onSealed(entry: SealedEntry): void {
    // The guard and the gateway can both report the same sealed entry.
    if (this.emitted.has(entry.seal.hash)) return;
    this.emitted.add(entry.seal.hash);
    if (this.emitted.size > 2000) this.emitted.delete(this.emitted.values().next().value!);
    this.broadcast({ type: "append", block: entry });
    // Fire and forget: the decision is already sealed; delivery must not delay it.
    if (this.alerts.size > 0) void this.alerts.dispatchEntry(entry);
  }

  private broadcast(data: unknown): void {
    const payload = `data: ${JSON.stringify(data)}\n\n`;
    for (const c of this.clients) {
      try { c.write(payload); } catch { this.clients.delete(c); }
    }
  }

  private json(res: http.ServerResponse, status: number, body: unknown): void {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  }

  private async body(req: http.IncomingMessage): Promise<any> {
    let raw = "";
    for await (const c of req) {
      raw += c;
      if (raw.length > 5 * 1024 * 1024) throw new Error("Request body too large");
    }
    return raw ? JSON.parse(raw) : {};
  }

  private keyMatches(candidate: string | undefined): boolean {
    const key = this.options.apiKey;
    if (!key || !candidate) return false;
    const a = Buffer.from(candidate);
    const b = Buffer.from(key);
    return a.length === b.length && nodeCrypto.timingSafeEqual(a, b);
  }

  private sessionToken(req: http.IncomingMessage): string | undefined {
    const cookie = req.headers.cookie ?? "";
    return /(?:^|;\s*)witness_session=([A-Za-z0-9_-]+)/.exec(cookie)?.[1];
  }

  private isAuthorized(req: http.IncomingMessage): boolean {
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    if (this.keyMatches(bearer)) return true;
    const token = this.sessionToken(req);
    const expires = token ? this.sessions.get(token) : undefined;
    if (expires && expires > Date.now()) return true;
    if (token) this.sessions.delete(token);
    return false;
  }

  /** POST signs in with the API key and sets an HttpOnly cookie; DELETE signs out; GET reports state. */
  private async handleSession(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (req.method === "GET") {
      this.json(res, 200, { required: !!this.options.apiKey, signedIn: !this.options.apiKey || this.isAuthorized(req) });
      return;
    }
    if (req.method === "DELETE") {
      const token = this.sessionToken(req);
      if (token) this.sessions.delete(token);
      res.setHeader("Set-Cookie", "witness_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
      this.json(res, 200, { ok: true });
      return;
    }
    if (req.method !== "POST") {
      this.json(res, 405, { error: "Use POST to sign in or DELETE to sign out" });
      return;
    }
    // Slow down key guessing: 5 failures per address per 10 minutes.
    const ip = req.socket.remoteAddress ?? "unknown";
    const recent = (this.failedSignIns.get(ip) ?? []).filter((t) => t > Date.now() - 600_000);
    if (recent.length >= 5) {
      res.setHeader("Retry-After", "600");
      this.json(res, 429, { error: "Too many failed sign-ins. Try again in 10 minutes." });
      return;
    }
    const b = await this.body(req);
    if (!this.options.apiKey) {
      this.json(res, 200, { ok: true, required: false });
      return;
    }
    if (!this.keyMatches(typeof b.apiKey === "string" ? b.apiKey : undefined)) {
      this.failedSignIns.set(ip, [...recent, Date.now()]);
      this.log(`[Auth] Failed dashboard sign-in from ${ip}`);
      this.json(res, 401, { error: "That access key is not valid" });
      return;
    }
    this.failedSignIns.delete(ip);
    const token = nodeCrypto.randomBytes(32).toString("base64url");
    const maxAge = 12 * 60 * 60;
    this.sessions.set(token, Date.now() + maxAge * 1000);
    // Behind a TLS proxy the cookie must also be marked Secure.
    const secure = this.options.secureCookies || req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
    res.setHeader("Set-Cookie", `witness_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`);
    this.json(res, 200, { ok: true });
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const origin = req.headers.origin;
    if (origin && (this.options.corsOrigins ?? []).includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

    const p = url.pathname;

    // Unauthenticated: liveness for container health checks, and signing in.
    if (req.method === "GET" && p === "/api/health") {
      this.json(res, 200, { ok: true, auth: this.options.apiKey ? "required" : "none" });
      return;
    }
    if (p === "/api/session") {
      await this.handleSession(req, res);
      return;
    }

    const isApi = p.startsWith("/api/") || p.startsWith("/v1/");
    if (isApi && this.options.apiKey && !this.isAuthorized(req)) {
      this.json(res, 401, { error: "Sign in required: send the API key as a Bearer token or sign in at /api/session" });
      return;
    }

    if (req.method === "GET" && p === "/api/status") {
      const chain = await this.readChain();
      const anchors = await this.readAnchors();
      this.json(res, 200, {
        ok: true,
        product: "PegBit Witness Server",
        targetDir: this.options.dataDir,
        monitoring: this.evidencePath,
        count: chain.length,
        anchors: anchors.length,
        lastAnchor: anchors[anchors.length - 1]?.receipt ?? null,
        proxy: this.options.proxy ? { port: this.options.proxy.port, upstream: this.options.proxy.upstream, failMode: "closed" } : null,
        frozenAgents: Object.fromEntries(this.guard.frozenAgents()),
        pendingApprovals: this.approvals.size,
        alertDestinations: this.alerts.names(),
        subscribers: this.clients.size,
      });
      return;
    }
    if (req.method === "GET" && p === "/api/chain") {
      const chain = await this.readChain();
      this.json(res, 200, { ok: true, count: chain.length, chain });
      return;
    }
    if (req.method === "GET" && p === "/api/anchors") {
      this.json(res, 200, { ok: true, anchors: await this.readAnchors() });
      return;
    }
    if (req.method === "GET" && p === "/api/verify") {
      this.json(res, 200, await this.verify());
      return;
    }
    if (req.method === "GET" && p === "/api/policy") {
      // Decoy values are deliberately not returned: they only work while secret.
      const { tenantId, systemId, tools, agents, untrustedSensitiveAction, decoys } = this.options.policy;
      this.json(res, 200, {
        tenantId, systemId, tools, agents,
        untrustedSensitiveAction: untrustedSensitiveAction ?? "review",
        decoyCount: decoys?.length ?? 0,
        defaultTool: this.options.policy.defaultTool ?? null,
        protectedResources: protectedFor(this.options),
        escalation: this.options.policy.escalation ?? { maxViolations: 3, windowSec: 600 },
        baseline: this.options.policy.baseline ?? { warmup: 20, action: "review" },
        approvalTimeoutSec: this.options.approvalTimeoutSec ?? 120,
        anchorIntervalSec: this.options.anchorIntervalSec ?? 60,
      });
      return;
    }
    if (req.method === "GET" && p === "/api/agents") {
      this.json(res, 200, { agents: this.options.policy.agents, frozen: Object.fromEntries(this.guard.frozenAgents()) });
      return;
    }
    if (req.method === "GET" && p === "/api/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
      this.clients.add(res);
      res.write(`data: ${JSON.stringify({ type: "init", chain: await this.readChain(), anchors: await this.readAnchors(), approvals: this.pendingApprovals(), dir: this.options.dataDir, file: path.basename(this.evidencePath), live: true })}\n\n`);
      const ping = setInterval(() => res.write(": ping\n\n"), 20000);
      req.on("close", () => { clearInterval(ping); this.clients.delete(res); });
      return;
    }

    if (req.method === "GET" && p === "/api/approvals") {
      this.json(res, 200, { approvals: this.pendingApprovals() });
      return;
    }
    const approvalMatch = /^\/api\/approvals\/([^/]+)$/.exec(p);
    if (req.method === "POST" && approvalMatch) {
      const b = await this.body(req);
      const approverId = String(b.approverId ?? "").trim();
      if (!approverId) {
        this.json(res, 400, { error: "approverId is required: every decision is recorded with the person who made it" });
        return;
      }
      const found = this.resolveApproval(decodeURIComponent(approvalMatch[1]!), b.approved === true, approverId);
      this.json(res, found ? 200 : 404, found ? { ok: true } : { error: "No pending approval with that id (it may have timed out)" });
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
        tenantId: this.options.policy.tenantId,
        riskScore: 0,
        findings: [],
        evidence: { seq: -1, hash: "none" },
        ...(this.options.dashboardUrl ? { dashboardUrl: this.options.dashboardUrl } : {}),
      };
      this.json(res, 200, { results: await this.alerts.send(test) });
      return;
    }

    if (req.method === "POST" && p === "/api/anchor") {
      this.json(res, 200, { ok: true, anchor: await this.anchorNow() });
      return;
    }

    if (req.method === "POST" && p === "/v1/guard/ingest") {
      const b = await this.body(req);
      const { scan, record } = await this.guard.ingest(String(b.text ?? ""), {
        agentId: b.agentId, sessionId: b.sessionId, source: (b.source ?? "document") as ContentSource, origin: b.origin ?? "unknown", trusted: b.trusted,
      });
      this.json(res, 200, { scan, sessionTrust: this.guard.sessionTrust(b.sessionId), evidence: { seq: record.seal.seq, hash: record.seal.hash } });
      return;
    }

    if (req.method === "POST" && p === "/v1/guard/decide") {
      const b = await this.body(req);
      try {
        const verdict = await this.guard.decide(b.agentId, b.sessionId, b.tool, b.args);
        this.json(res, 200, { allowed: true, verdict });
      } catch (err) {
        if (!(err instanceof WitnessBlockedError)) throw err;
        this.json(res, 403, { allowed: false, verdict: err.verdict, evidence: err.record ? { seq: err.record.seal.seq, hash: err.record.seal.hash } : undefined });
      }
      return;
    }

    if (req.method === "POST" && p === "/v1/guard/result") {
      const b = await this.body(req);
      const entry = await this.guard.recordResult({
        agentId: b.agentId, sessionId: b.sessionId, tool: b.tool, ok: b.ok !== false,
        inputHash: b.inputHash, outputHash: b.outputHash, latencyMs: b.latencyMs, error: b.error,
      });
      this.json(res, 200, { evidence: { seq: entry.seal.seq, hash: entry.seal.hash } });
      return;
    }

    const freeze = /^\/api\/agents\/([^/]+)\/(freeze|unfreeze)$/.exec(p);
    if (req.method === "POST" && freeze) {
      const b = await this.body(req);
      const agentId = decodeURIComponent(freeze[1]!);
      const entry = freeze[2] === "freeze"
        ? await this.guard.freeze(agentId, b.reason ?? "Frozen by operator from the dashboard")
        : await this.guard.unfreeze(agentId, b.operatorId ?? "dashboard_operator");
      this.json(res, 200, { ok: true, frozen: Object.fromEntries(this.guard.frozenAgents()), evidence: { seq: entry.seal.seq, hash: entry.seal.hash } });
      return;
    }

    if (req.method === "GET" && this.options.dashboardDir && (await this.serveStatic(p, res))) return;

    this.json(res, 404, { error: "Not found" });
  }

  /** Serves the built dashboard so one address gives the UI and the API. */
  private async serveStatic(urlPath: string, res: http.ServerResponse): Promise<boolean> {
    // The console loads its own files by relative path, so it lives at /console/.
    if (urlPath === "/" || urlPath === "/dashboard" || urlPath === "/console") {
      res.writeHead(302, { Location: "/console/" });
      res.end();
      return true;
    }
    const root = path.resolve(this.options.dashboardDir!);
    const aliases: Record<string, string> = {
      "/verifier": "verifier.html",
      "/brief": "brief.html",
      "/proposal": "proposal.html",
    };
    const rel = aliases[urlPath] ?? decodeURIComponent(urlPath).replace(/^\/+/, "");
    // Only the console and the read-only pages. The classic dashboard renders
    // evidence text as HTML and must never be served next to live data.
    const servable = /^(console\/|verifier(\.html|\/)|brief(\.html|\/)|proposal(\.html|\/))/;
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
