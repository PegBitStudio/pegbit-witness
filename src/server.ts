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
import { canonical, sha256 } from "./audit.ts";
import { anchorBatch, HttpRFC3161Client, LocalMockTSA, verifyAnchorReceipt, type AnchorReceipt, type TimestampAuthorityClient } from "./anchor.ts";
import type { SealedEntry } from "./contract.ts";
import { WitnessBlockedError, WitnessGuard, type AgentPolicy, type ContentSource, type ToolPolicy } from "./guard.ts";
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
}

export interface WitnessServerOptions {
  readonly dataDir: string;
  readonly policy: WitnessPolicyFile;
  /** Dashboard API, tool gateway and live feed. Default 3001. */
  readonly port?: number;
  /** Model gateway. Omit to run without one. */
  readonly proxy?: { readonly port: number; readonly upstream: string };
  /** Seconds between anchoring runs. 0 disables. Default 60. */
  readonly anchorIntervalSec?: number;
  /** RFC 3161 endpoint. Default DigiCert's public TSA. */
  readonly tsaUrl?: string;
  /** Use the local mock TSA instead of a public one (offline development only). */
  readonly offlineTsa?: boolean;
  /** When set, POST endpoints require `Authorization: Bearer <key>`. */
  readonly apiKey?: string;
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

export class WitnessServer {
  readonly evidencePath: string;
  readonly anchorsPath: string;
  readonly sink: FileAppendSink;
  readonly guard: WitnessGuard;
  private readonly options: WitnessServerOptions;
  private readonly clients = new Set<http.ServerResponse>();
  private server: http.Server | null = null;
  private proxy: WitnessProxy | null = null;
  private anchorTimer: NodeJS.Timeout | null = null;
  private anchoring = false;
  private readonly log: (line: string) => void;

  constructor(options: WitnessServerOptions) {
    this.options = options;
    this.log = options.log ?? ((l) => console.log(l));
    fs.mkdirSync(options.dataDir, { recursive: true });
    this.evidencePath = path.join(options.dataDir, "evidence.jsonl");
    this.anchorsPath = path.join(options.dataDir, "anchors.jsonl");
    this.sink = new FileAppendSink({ filePath: this.evidencePath });
    this.guard = new WitnessGuard({
      sink: this.sink,
      tenantId: options.policy.tenantId,
      systemId: options.policy.systemId,
      tools: options.policy.tools,
      agents: options.policy.agents,
      decoys: options.policy.decoys,
      untrustedSensitiveAction: options.policy.untrustedSensitiveAction,
      onEvent: (e) => this.onSealed(e),
    });
  }

  async start(): Promise<{ port: number; proxyPort?: number }> {
    await this.sink.init();
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        if (!res.headersSent) this.json(res, 500, { error: err instanceof Error ? err.message : String(err) });
      });
    });
    const port = await new Promise<number>((resolve, reject) => {
      this.server!.on("error", reject);
      this.server!.listen(this.options.port ?? 3001, () => resolve((this.server!.address() as { port: number }).port));
    });

    let proxyPort: number | undefined;
    if (this.options.proxy) {
      this.proxy = new WitnessProxy({
        sink: this.sink,
        upstreamBaseUrl: this.options.proxy.upstream,
        guard: this.guard,
        failMode: "closed",
        defaultTenantId: this.options.policy.tenantId,
        defaultSystemId: this.options.policy.systemId,
        onSealed: (e) => this.onSealed(e),
      });
      proxyPort = (await this.proxy.listen(this.options.proxy.port, "127.0.0.1")).port;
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

  private onSealed(entry: SealedEntry): void {
    this.broadcast({ type: "append", block: entry });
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

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

    if (req.method === "POST" && this.options.apiKey && req.headers.authorization !== `Bearer ${this.options.apiKey}`) {
      this.json(res, 401, { error: "Missing or wrong API key" });
      return;
    }

    const p = url.pathname;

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
    if (req.method === "GET" && p === "/api/agents") {
      this.json(res, 200, { agents: this.options.policy.agents, frozen: Object.fromEntries(this.guard.frozenAgents()) });
      return;
    }
    if (req.method === "GET" && p === "/api/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
      this.clients.add(res);
      res.write(`data: ${JSON.stringify({ type: "init", chain: await this.readChain(), anchors: await this.readAnchors(), dir: this.options.dataDir, file: path.basename(this.evidencePath), live: true })}\n\n`);
      const ping = setInterval(() => res.write(": ping\n\n"), 20000);
      req.on("close", () => { clearInterval(ping); this.clients.delete(res); });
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

    this.json(res, 404, { error: "Not found" });
  }
}
