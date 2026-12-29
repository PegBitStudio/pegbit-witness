/**
 * PegBit Witness — Institutional Streaming Reverse Proxy Gateway
 * 
 * Production Hardening:
 * 1. Constant Memory Footprint ($O(1)$ RAM usage) via real-time stream hashing
 * 2. Protection against Heap Exhaustion / OOM with strict payload size ceilings (413 Payload Too Large)
 * 3. Zero-delay streaming pass-through for Server-Sent Events (SSE) and JSON
 * 4. Asynchronous fail-open sealing to prevent backpressure bottlenecks
 */

import http from "node:http";
import https from "node:https";
import nodeCrypto from "node:crypto";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { URL } from "node:url";
import { canonical, record, sha256 } from "./audit.ts";
import type { AuditSink } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import { agentNameAllowed, refusalNotice, WitnessBlockedError, type WitnessGuard } from "./guard.ts";
import { limitFor, ModelLimiter, type ModelLimits } from "./model-limits.ts";

/**
 * Every answer from the gateway carries `x-witness-source`: "gateway" when Witness itself refused or failed
 * (wrong gateway key, blocked tool call, Witness could not record), "provider" when the AI provider answered
 * and Witness only passed it on. An app that falls back around the gateway should do so on "gateway" answers
 * only. A provider's own 401 (a wrong key) is not a gateway problem, and treating it as one hides it.
 */
export const SOURCE_HEADER = "x-witness-source";

/** Keep provider diagnostics useful without putting prompts or arbitrary response bodies in evidence. */
function providerErrorDetails(status: number, headers: http.IncomingHttpHeaders, body: Buffer): Record<string, string | number> {
  let parsed: any;
  try {
    const encoding = String(headers["content-encoding"] ?? "").toLowerCase();
    const decoded = encoding === "gzip" ? gunzipSync(body, { maxOutputLength: 8192 })
      : encoding === "deflate" ? inflateSync(body, { maxOutputLength: 8192 })
      : encoding === "br" ? brotliDecompressSync(body, { maxOutputLength: 8192 }) : body;
    parsed = JSON.parse(decoded.toString("utf-8"));
  } catch { parsed = undefined; }
  const err = parsed?.error ?? parsed;
  const safe = (value: unknown, max = 160): string | undefined =>
    typeof value === "string" && /^[\w .:/\[\]-]+$/.test(value) ? value.slice(0, max) : undefined;
  const metadata: Record<string, string | number> = { providerStatus: status };
  const errorType = safe(err?.type);
  const errorCode = safe(err?.code);
  const errorParam = safe(err?.param);
  const requestId = safe(headers["request-id"] ?? headers["x-request-id"] ?? headers["anthropic-request-id"]);
  if (errorType) metadata.providerErrorType = errorType;
  if (errorCode) metadata.providerErrorCode = errorCode;
  if (errorParam) metadata.providerErrorParam = errorParam;
  if (requestId) metadata.providerRequestId = requestId;
  metadata.diagnosticClass = status === 400 ? "invalid_request" : status === 401 || status === 403 ? "provider_auth" : status === 408 || status === 504 ? "timeout" : status === 429 ? "rate_limit" : status >= 500 ? "provider_failure" : "provider_rejection";
  return metadata;
}

export interface WitnessProxyOptions {
  readonly sink: AuditSink;
  readonly upstreamBaseUrl: string; // e.g. "https://api.openai.com"
  readonly defaultTenantId?: string;
  readonly defaultSystemId?: string;
  readonly maxBodyBytes?: number; // default: 50MB
  readonly port?: number;
  readonly host?: string;
  readonly onSealed?: (entry: SealedEntry) => void;
  /**
   * Called when the AI provider refuses the key the gateway itself holds (401 or 403). That is a problem with
   * Witness's own settings, not with the app, so someone should be told. Never called when the app brings its own key.
   */
  readonly onUpstreamKeyRejected?: (status: number) => void;
  /**
   * "open" (default): stream straight through and seal afterwards; a sealing
   * failure is logged and the traffic still flows.
   * "closed": the request is sealed before it is forwarded, and refused with
   * 503 if it cannot be. Nothing reaches the model unrecorded.
   */
  readonly failMode?: "open" | "closed";
  /**
   * When set, the proxy inspects traffic: tool results sent to the model are
   * scanned for prompt injection, and every tool call the model proposes is
   * decided by the guard. A blocked call never reaches the agent; the client
   * receives 403 with the verdict. Implies buffering (no streaming pass-through).
   */
  readonly guard?: WitnessGuard;
  /**
   * When set (inspected mode), callers must send it as `x-witness-key`, so a
   * client cannot act under, or get frozen as, another agent's identity.
   */
  readonly gatewayKey?: string;
  /** Several accepted gateway keys, e.g. one per agent. A key with `agents` may act only as those (x-subject-id). */
  readonly gatewayKeys?: readonly (string | { readonly key: string; readonly name?: string; readonly agents?: readonly string[] })[];
  /**
   * The real AI provider key, held by Witness only. Any key the caller sends is
   * removed and this one is used, so agents never hold a key that would let
   * them call the model directly, around Witness.
   */
  readonly upstreamKey?: string;
  /** Per-feature call limits (read on every call, so a policy change applies at once). */
  readonly modelLimits?: () => ModelLimits | undefined;
  /** "watch" records a call that would have been refused and lets it through; "enforce" refuses it with 429. */
  readonly limitMode?: () => "watch" | "enforce";
  /** Shared with the workspace, which fills it from the evidence at start-up. */
  readonly limiter?: ModelLimiter;
}

/** A tool call proposed by a model, extracted from an OpenAI or Anthropic response. */
export interface ProposedToolCall {
  readonly name: string;
  readonly args: unknown;
}

/** Untrusted content (tool results) found in a request body. */
export interface ToolResultContent {
  readonly id: string;
  readonly text: string;
  /** Tool that produced it, matched from the earlier tool call in the same request. */
  readonly tool?: string;
}

function parseMaybeJson(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v); } catch { return v; }
}

function contentText(c: unknown): string {
  if (typeof c === "string") return c;
  if (Array.isArray(c)) return c.map((b) => (typeof b === "string" ? b : (b as { text?: string })?.text ?? "")).join("\n");
  return c == null ? "" : canonical(c);
}

/**
 * Extracts proposed tool calls from a model response body. Handles OpenAI Chat
 * Completions, OpenAI Responses, Anthropic Messages, and the SSE stream form
 * of each.
 */
export function extractToolCalls(body: string): ProposedToolCall[] {
  const calls: ProposedToolCall[] = [];
  const fromObject = (o: any) => {
    if (!o || typeof o !== "object") return;
    for (const choice of o.choices ?? []) {
      for (const tc of choice?.message?.tool_calls ?? []) {
        if (tc?.function?.name) calls.push({ name: tc.function.name, args: parseMaybeJson(tc.function.arguments) });
      }
    }
    for (const item of Array.isArray(o.output) ? o.output : []) {
      if (item?.type === "function_call" && item.name) calls.push({ name: item.name, args: parseMaybeJson(item.arguments) });
    }
    for (const block of Array.isArray(o.content) ? o.content : []) {
      if (block?.type === "tool_use" && block.name) calls.push({ name: block.name, args: block.input });
    }
    // Gemini (generateContent and each streamed chunk): candidates[].content.parts[].functionCall
    for (const cand of Array.isArray(o.candidates) ? o.candidates : []) {
      for (const part of Array.isArray(cand?.content?.parts) ? cand.content.parts : []) {
        if (part?.functionCall?.name) calls.push({ name: part.functionCall.name, args: part.functionCall.args ?? {} });
      }
    }
  };

  const trimmed = body.trim();
  if (trimmed.startsWith("{")) {
    try { fromObject(JSON.parse(trimmed)); } catch { /* not JSON */ }
    return calls;
  }
  // Gemini streamGenerateContent without alt=sse returns a JSON array of chunks.
  if (trimmed.startsWith("[")) {
    try { for (const chunk of JSON.parse(trimmed)) fromObject(chunk); } catch { /* not JSON */ }
    return calls;
  }

  // SSE: assemble streamed tool calls by index.
  const openai = new Map<number, { name: string; args: string }>();
  const anthropic = new Map<number, { name: string; args: string }>();
  for (const line of body.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    let ev: any;
    try { ev = JSON.parse(line.slice(5).trim()); } catch { continue; }
    for (const tc of ev?.choices?.[0]?.delta?.tool_calls ?? []) {
      const cur = openai.get(tc.index ?? 0) ?? { name: "", args: "" };
      if (tc.function?.name) cur.name += tc.function.name;
      if (tc.function?.arguments) cur.args += tc.function.arguments;
      openai.set(tc.index ?? 0, cur);
    }
    if (ev?.type === "content_block_start" && ev.content_block?.type === "tool_use") {
      anthropic.set(ev.index, { name: ev.content_block.name, args: "" });
    }
    if (ev?.type === "content_block_delta" && ev.delta?.type === "input_json_delta" && anthropic.has(ev.index)) {
      anthropic.get(ev.index)!.args += ev.delta.partial_json ?? "";
    }
    if (ev?.type === "response.output_item.done" && ev.item?.type === "function_call") {
      calls.push({ name: ev.item.name, args: parseMaybeJson(ev.item.arguments) });
    }
    // Gemini SSE (alt=sse): each event is a whole chunk; function calls arrive complete.
    if (Array.isArray(ev?.candidates)) fromObject(ev);
  }
  for (const c of [...openai.values(), ...anthropic.values()]) {
    if (c.name) calls.push({ name: c.name, args: parseMaybeJson(c.args || "{}") });
  }
  return calls;
}

/** The newest message the user sent, as text, in any of the supported request formats. */
export function latestUserText(body: string): string {
  let o: any;
  try { o = JSON.parse(body); } catch { return ""; }
  if (typeof o?.input === "string") return o.input;
  const list = [o?.messages, o?.input, o?.contents].find((l) => Array.isArray(l)) ?? [];
  const last = [...list].reverse().find((m: any) => m?.role === "user" || (o?.contents && !m?.role));
  const parts = typeof last?.content === "string" ? [last.content] : [...(Array.isArray(last?.content) ? last.content : []), ...(Array.isArray(last?.parts) ? last.parts : [])].filter((b: any) => typeof b?.text === "string").map((b: any) => b.text);
  return parts.join("\n");
}

/** Extracts tool results (untrusted content) from an OpenAI or Anthropic request body. */
export function extractToolResults(body: string): ToolResultContent[] {
  let o: any;
  try { o = JSON.parse(body); } catch { return []; }
  const out: { id: string; text: string }[] = [];
  const names = new Map<string, string>();
  for (const m of Array.isArray(o?.messages) ? o.messages : []) {
    for (const tc of m?.tool_calls ?? []) if (tc?.id && tc.function?.name) names.set(tc.id, tc.function.name);
    if (m?.role === "tool") out.push({ id: m.tool_call_id ?? "tool", text: contentText(m.content) });
    if (Array.isArray(m?.content)) {
      for (const b of m.content) {
        if (b?.type === "tool_use" && b.id && b.name) names.set(b.id, b.name);
        if (b?.type === "tool_result") out.push({ id: b.tool_use_id ?? "tool", text: contentText(b.content) });
      }
    }
  }
  for (const item of Array.isArray(o?.input) ? o.input : []) {
    if (item?.type === "function_call" && item.call_id && item.name) names.set(item.call_id, item.name);
    if (item?.type === "function_call_output") out.push({ id: item.call_id ?? "tool", text: contentText(item.output) });
  }
  // Gemini: contents[].parts[].functionResponse { name, response }
  let n = 0;
  for (const c of Array.isArray(o?.contents) ? o.contents : []) {
    for (const part of Array.isArray(c?.parts) ? c.parts : []) {
      const fr = part?.functionResponse;
      if (fr?.name) {
        const id = fr.id ?? `${fr.name}#${n++}`;
        names.set(id, fr.name);
        out.push({ id, text: typeof fr.response === "string" ? fr.response : contentText(fr.response?.content ?? fr.response?.result ?? fr.response) });
      }
    }
  }
  return out.map((r) => (names.has(r.id) ? { ...r, tool: names.get(r.id)! } : r));
}

/**
 * The request path for the evidence record, with credentials removed. Gemini
 * and some gateways pass the API key in the query string (?key=…), which must
 * never be sealed into a permanent record.
 */
export function redactUrl(url: string | undefined): string {
  const u = new URL(url ?? "/", "http://x");
  for (const k of [...u.searchParams.keys()]) {
    if (/^(key|api[_-]?key|access[_-]?token|token|auth|signature|sig|code|secret|password)$/i.test(k)) u.searchParams.set(k, "REDACTED");
  }
  return u.pathname + (u.searchParams.toString() ? `?${u.searchParams.toString()}` : "");
}

export class WitnessProxy {
  private server: http.Server | null = null;
  private sink: AuditSink;
  private upstreamUrl: URL;
  private defaultTenantId: string;
  private defaultSystemId?: string;
  private maxBodyBytes: number;
  private onSealed?: (entry: SealedEntry) => void;
  private options: WitnessProxyOptions;
  private limiter: ModelLimiter;

  constructor(options: WitnessProxyOptions) {
    this.options = options;
    this.limiter = options.limiter ?? new ModelLimiter();
    this.sink = options.sink;
    this.upstreamUrl = new URL(options.upstreamBaseUrl);
    this.defaultTenantId = options.defaultTenantId ?? "default_tenant";
    this.defaultSystemId = options.defaultSystemId;
    this.maxBodyBytes = options.maxBodyBytes ?? 50 * 1024 * 1024; // 50MB ceiling
    this.onSealed = options.onSealed;
  }

  /** A 401 or 403 from the provider while the gateway's own key was used means that key is wrong or revoked. */
  private noteUpstreamStatus(status: number): void {
    if ((status === 401 || status === 403) && this.options.upstreamKey) this.options.onUpstreamKeyRejected?.(status);
  }

  public async listen(port: number = 8080, host: string = "0.0.0.0"): Promise<{ port: number; host: string }> {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => this.handleRequest(req, res));
      this.server.on("error", reject);
      this.server.listen(port, host, () => {
        const addr = this.server!.address();
        if (typeof addr === "object" && addr !== null) {
          resolve({ port: addr.port, host: addr.address });
        } else {
          resolve({ port, host });
        }
      });
    });
  }

  /** Agents never hold the provider key: whatever key they sent is dropped and Witness's own is used. */
  private useUpstreamKey(headers: Record<string, string | string[] | undefined>, host: string): void {
    const key = this.options.upstreamKey;
    if (!key) return;
    for (const h of ["authorization", "x-api-key", "api-key", "x-goog-api-key"]) delete headers[h];
    if (/anthropic\.com$/i.test(host)) headers["x-api-key"] = key;
    else if (/openai\.azure\.com$/i.test(host)) headers["api-key"] = key;
    else headers.authorization = `Bearer ${key}`;
  }

  public async close(): Promise<void> {
    return new Promise((resolve) => {
      if (this.server) {
        this.server.close(() => {
          this.server = null;
          resolve();
        });
      } else {
        resolve();
      }
    });
  }

  private seenToolResults = new Map<string, Set<string>>();

  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    if (this.options.failMode === "closed" || this.options.guard) {
      this.handleInspected(req, res).catch((err) => {
        if (!res.headersSent) {
          res.writeHead(503, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
          res.end(JSON.stringify({ error: { type: "witness_unavailable", message: `Witness could not record this request: ${err instanceof Error ? err.message : String(err)}` } }));
        } else {
          res.end();
        }
      });
      return;
    }
    const startTime = Date.now();
    const traceId = (req.headers["x-trace-id"] as string) ?? `proxy_${Math.random().toString(36).substring(2, 10)}_${startTime}`;
    const tenantId = (req.headers["x-tenant-id"] as string) ?? this.defaultTenantId;
    const systemId = (req.headers["x-system-id"] as string) ?? this.defaultSystemId;
    const subjectId = (req.headers["x-subject-id"] as string) ?? "proxy_client";

    const targetPath = req.url ?? "/";
    const targetUrl = new URL(targetPath, this.upstreamUrl);
    const isHttps = targetUrl.protocol === "https:";
    const requester = isHttps ? https.request : http.request;

    // Filter headers
    const forwardedHeaders = { ...req.headers };
    forwardedHeaders.host = targetUrl.host;
    delete forwardedHeaders["x-trace-id"];
    delete forwardedHeaders["x-tenant-id"];
    delete forwardedHeaders["x-system-id"];
    delete forwardedHeaders["x-subject-id"];
    this.useUpstreamKey(forwardedHeaders, targetUrl.hostname);

    // $O(1)$ RAM Incremental Streaming Hasher
    const inputHasher = nodeCrypto.createHash("sha256");
    let bytesReceived = 0;
    let modelName = "unknown_model";
    let smallHeaderBuffer = "";

    const upstreamReq = requester(
      targetUrl,
      {
        method: req.method,
        headers: forwardedHeaders,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 500, { ...upstreamRes.headers, [SOURCE_HEADER]: "provider" });
        this.noteUpstreamStatus(upstreamRes.statusCode ?? 500);

        const outputHasher = nodeCrypto.createHash("sha256");
        let responseBytes = 0;
        const statusCode = upstreamRes.statusCode ?? 500;
        let errorPreview = Buffer.alloc(0);

        // Stream response directly to client with zero memory accumulation
        upstreamRes.on("data", (chunk: Buffer) => {
          responseBytes += chunk.length;
          outputHasher.update(chunk);
          if (statusCode >= 400 && errorPreview.length < 8192) {
            errorPreview = Buffer.concat([errorPreview, chunk.subarray(0, 8192 - errorPreview.length)]);
          }
          res.write(chunk);
        });

        upstreamRes.on("end", async () => {
          res.end();
          const latencyMs = Date.now() - startTime;
          const inputHash = inputHasher.digest("hex");
          const outputHash = outputHasher.digest("hex");

          const outcome = statusCode >= 200 && statusCode < 400 ? "ok" : "failed";
          const metadata = statusCode >= 400 ? providerErrorDetails(statusCode, upstreamRes.headers, errorPreview) : undefined;

          // Asynchronous fail-open sealing onto AuditSink
          try {
            const sealed = await record(this.sink, {
              traceId,
              at: new Date(startTime).toISOString(),
              subjectId,
              tenantId,
              systemId,
              operation: "proxy_stream",
              summary: `Request and response: ${req.method ?? "POST"} ${redactUrl(req.url)} -> ${statusCode} (${modelName}) [${responseBytes} bytes]`,
              outcome,
              provider: targetUrl.hostname,
              model: modelName,
              latencyMs,
              payloadProof: {
                inputHash,
                outputHash,
              },
              ...(metadata ? { metadata } : {}),
            });

            if (this.onSealed) {
              this.onSealed(sealed);
            }
          } catch (err) {
            console.warn(`[Witness Proxy] Asynchronous sealing warning:`, err);
          }
        });
      }
    );

    upstreamReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
        res.end(JSON.stringify({ error: "Bad Gateway", message: err.message }));
      }
    });

    // Stream incoming request bytes directly to upstream while hashing
    req.on("data", (chunk: Buffer) => {
      bytesReceived += chunk.length;
      if (bytesReceived > this.maxBodyBytes) {
        req.destroy();
        upstreamReq.destroy();
        if (!res.headersSent) {
          res.writeHead(413, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
          res.end(JSON.stringify({ error: "Payload Too Large", maxBytes: this.maxBodyBytes }));
        }
        return;
      }

      inputHasher.update(chunk);
      upstreamReq.write(chunk);

      // Peek initial 1KB to extract model name without buffering full payload in RAM
      if (smallHeaderBuffer.length < 1024) {
        smallHeaderBuffer += chunk.toString("utf-8");
        const match = smallHeaderBuffer.match(/"model"\s*:\s*"([^"]+)"/);
        if (match && match[1]) {
          modelName = match[1];
        }
      }
    });

    req.on("end", () => {
      upstreamReq.end();
    });
  }

  /**
   * Buffered path: seal before forwarding (fail-closed), scan tool results,
   * and decide every proposed tool call before the agent sees it.
   */
  private async handleInspected(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const startTime = Date.now();
    const traceId = (req.headers["x-trace-id"] as string) ?? `proxy_${nodeCrypto.randomUUID()}`;
    const sessionId = (req.headers["x-witness-session"] as string) ?? traceId;
    const tenantId = (req.headers["x-tenant-id"] as string) ?? this.defaultTenantId;
    const systemId = (req.headers["x-system-id"] as string) ?? this.defaultSystemId;
    let subjectId = (req.headers["x-subject-id"] as string) ?? "proxy_client";
    const guard = this.options.guard;

    const accepted = [...(this.options.gatewayKey ? [this.options.gatewayKey] : []), ...(this.options.gatewayKeys ?? [])];
    if (accepted.length) {
      const presented = Buffer.from(String(req.headers["x-witness-key"] ?? ""));
      const used = accepted.map((k) => (typeof k === "string" ? { key: k } : k)).find((k) => {
        const expected = Buffer.from(k.key);
        return presented.length === expected.length && nodeCrypto.timingSafeEqual(presented, expected);
      });
      if (!used) {
        req.resume();
        res.writeHead(401, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
        res.end(JSON.stringify({ error: { type: "witness_unauthorized", message: "Missing or wrong x-witness-key header for the Witness gateway" } }));
        return;
      }
      const agents = "agents" in used ? used.agents : undefined;
      // A key for exactly one agent already says who is calling.
      if (agents?.length === 1 && !agents[0]!.endsWith("*") && !req.headers["x-subject-id"]) subjectId = agents[0]!;
      if (!agentNameAllowed(agents, subjectId)) {
        req.resume();
        const claimed = String(req.headers["x-subject-id"] ?? "");
        const refused = await guard?.refuseIdentity({ keyName: ("name" in used && used.name) || "agent key", claimed, sessionId });
        res.writeHead(403, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
        res.end(JSON.stringify({ error: {
          type: "witness_blocked",
          message: claimed ? "This Witness key does not belong to the agent named in x-subject-id" : "Say which agent is calling in the x-subject-id header",
          ...(refused ? { verdict: refused.verdict, evidence: { seq: refused.record.seal.seq, hash: refused.record.seal.hash } } : {}),
        } }));
        return;
      }
    }

    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > this.maxBodyBytes) {
        res.writeHead(413, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
        res.end(JSON.stringify({ error: "Payload Too Large", maxBytes: this.maxBodyBytes }));
        return;
      }
      chunks.push(chunk as Buffer);
    }
    const body = Buffer.concat(chunks);
    const bodyText = body.toString("utf-8");
    // OpenAI and Anthropic name the model in the body; Gemini in the path (/models/gemini-…:generateContent).
    const modelName = /"model"\s*:\s*"([^"]+)"/.exec(bodyText.slice(0, 4096))?.[1]
      ?? /\/models\/([^/:?]+)/.exec(req.url ?? "")?.[1]
      ?? "unknown_model";
    const inputHash = nodeCrypto.createHash("sha256").update(body).digest("hex");

    // Scan tool results the agent is passing back to the model (once each).
    if (guard) {
      const seen = this.seenToolResults.get(sessionId) ?? new Set<string>();
      this.seenToolResults.set(sessionId, seen);
      for (const tr of extractToolResults(bodyText)) {
        const h = await sha256(tr.text);
        if (seen.has(h)) continue;
        seen.add(h);
        const { record: r } = await guard.ingest(tr.text, {
          agentId: subjectId,
          sessionId,
          source: "tool_output",
          origin: tr.tool ? `${tr.tool} (${tr.id})` : tr.id,
          trusted: guard.isTrustedToolOutput(tr.tool),
        });
        this.onSealed?.(r);
      }
    }

    // Text a user pastes in (an email, a page) can carry an attack too.
    const typed = guard?.scansUserText ? latestUserText(bodyText) : "";
    if (guard && typed.trim()) {
      const seen = this.seenToolResults.get(sessionId)!;
      const h = `user:${await sha256(typed)}`;
      if (!seen.has(h)) {
        seen.add(h);
        const { record: r } = await guard.ingest(typed, { agentId: subjectId, sessionId, source: "user", origin: "the user's message" });
        this.onSealed?.(r);
      }
    }

    // Per-feature call limits: counted before anything is sent. A refusal is itself sealed, so it can be shown later.
    const limit = limitFor(this.options.modelLimits?.(), systemId ?? "");
    const verdict = this.limiter.check(systemId ?? "", limit);
    if (verdict) {
      const enforcing = (this.options.limitMode?.() ?? "enforce") === "enforce";
      const what = `${systemId ?? "A feature"} reached its limit of ${verdict.limit} calls per ${verdict.window} (${verdict.count} so far)`;
      const refusal = await record(this.sink, {
        traceId, at: new Date().toISOString(), subjectId, tenantId, ...(systemId ? { systemId } : {}),
        operation: "model_limit_exceeded",
        summary: enforcing ? `Refused: ${what}` : `Would have been refused (watch mode): ${what}`,
        outcome: enforcing ? "failed" : "ok",
        provider: this.upstreamUrl.hostname, model: modelName,
        payloadProof: { inputHash, outputHash: "" },
      });
      this.onSealed?.(refusal);
      if (enforcing) {
        res.writeHead(429, { "Content-Type": "application/json", "Retry-After": String(verdict.retryAfterSec), [SOURCE_HEADER]: "gateway" });
        res.end(JSON.stringify({ error: { type: "witness_rate_limited", message: `${what}. Try again in ${verdict.retryAfterSec} seconds.`, window: verdict.window, limit: verdict.limit, retryAfterSec: verdict.retryAfterSec } }));
        return;
      }
    }
    this.limiter.record(systemId ?? "");

    // Fail-closed: the request is on the record before it leaves.
    const intent = await record(this.sink, {
      traceId,
      at: new Date(startTime).toISOString(),
      subjectId,
      tenantId,
      ...(systemId ? { systemId } : {}),
      operation: "model_request",
      summary: `Request: ${req.method ?? "POST"} ${redactUrl(req.url)} (${modelName}) [${body.length} bytes]`,
      outcome: "ok",
      provider: this.upstreamUrl.hostname,
      model: modelName,
      payloadProof: { inputHash, outputHash: "" },
    });
    this.onSealed?.(intent);

    const targetUrl = new URL(req.url ?? "/", this.upstreamUrl);
    const headers: Record<string, string | string[] | undefined> = { ...req.headers, host: targetUrl.host, "content-length": String(body.length) };
    for (const h of ["x-trace-id", "x-tenant-id", "x-system-id", "x-subject-id", "x-witness-session", "x-witness-key", "accept-encoding"]) delete headers[h];
    this.useUpstreamKey(headers, targetUrl.hostname);

    const upstream = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
      const requester = targetUrl.protocol === "https:" ? https.request : http.request;
      const up = requester(targetUrl, { method: req.method, headers }, (r) => {
        const parts: Buffer[] = [];
        let received = 0;
        r.on("data", (c: Buffer) => {
          // Buffered for inspection, so bounded like requests are.
          received += c.length;
          if (received > this.maxBodyBytes) {
            r.destroy(new Error(`model response larger than ${this.maxBodyBytes} bytes`));
            return;
          }
          parts.push(c);
        });
        r.on("end", () => resolve({ status: r.statusCode ?? 502, headers: r.headers, body: Buffer.concat(parts) }));
        r.on("error", reject);
      });
      up.on("error", reject);
      up.end(body);
    });

    const responseText = upstream.body.toString("utf-8");
    const toolCalls = extractToolCalls(responseText);
    // The model that actually answered, which can differ from the one requested (fallbacks, routing).
    const answeredBy = /"(?:model|modelVersion)"\s*:\s*"([^"]+)"/.exec(responseText.slice(0, 4096))?.[1] ?? modelName;
    const outputHash = nodeCrypto.createHash("sha256").update(upstream.body).digest("hex");
    const responseMetadata = upstream.status >= 400 ? providerErrorDetails(upstream.status, upstream.headers, upstream.body) : undefined;

    const sealedResponse = await record(this.sink, {
      traceId,
      at: new Date().toISOString(),
      subjectId,
      tenantId,
      ...(systemId ? { systemId } : {}),
      operation: "model_response",
      summary: `Response: ${upstream.status} from ${answeredBy}${toolCalls.length ? ` proposing ${toolCalls.map((t) => t.name).join(", ")}` : ""}`,
      outcome: upstream.status < 400 ? "ok" : "failed",
      provider: this.upstreamUrl.hostname,
      model: answeredBy,
      latencyMs: Date.now() - startTime,
      payloadProof: { inputHash, outputHash },
      ...(responseMetadata ? { metadata: responseMetadata } : {}),
    });
    this.onSealed?.(sealedResponse);

    if (guard) {
      for (const call of toolCalls) {
        try {
          await guard.decide(subjectId, sessionId, call.name, call.args);
        } catch (err) {
          if (!(err instanceof WitnessBlockedError)) throw err;
          if (err.record) this.onSealed?.(err.record);
          res.writeHead(403, { "Content-Type": "application/json", [SOURCE_HEADER]: "gateway" });
          res.end(JSON.stringify({
            error: {
              type: "witness_blocked",
              message: err.message,
              // Safe to pass on to the model as it is; the findings below are for people and logs.
              notice: refusalNotice(call.name),
              tool: call.name,
              // The refused call's own arguments, returned to the agent that proposed them.
              args: call.args,
              verdict: err.verdict,
              evidence: err.record ? { seq: err.record.seal.seq, hash: err.record.seal.hash } : undefined,
            },
          }));
          return;
        }
      }
    }

    const outHeaders = { ...upstream.headers };
    delete outHeaders["content-length"];
    delete outHeaders["transfer-encoding"];
    res.writeHead(upstream.status, { ...outHeaders, "content-length": String(upstream.body.length), [SOURCE_HEADER]: "provider" });
    this.noteUpstreamStatus(upstream.status);
    res.end(upstream.body);
  }
}
