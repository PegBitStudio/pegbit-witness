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
import { URL } from "node:url";
import { record } from "./audit.ts";
import type { AuditSink, SealedEntry } from "./contract.ts";

export interface WitnessProxyOptions {
  readonly sink: AuditSink;
  readonly upstreamBaseUrl: string; // e.g. "https://api.openai.com"
  readonly defaultTenantId?: string;
  readonly defaultSystemId?: string;
  readonly maxBodyBytes?: number; // default: 50MB
  readonly port?: number;
  readonly host?: string;
  readonly onSealed?: (entry: SealedEntry) => void;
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

  constructor(options: WitnessProxyOptions) {
    this.options = options;
    this.sink = options.sink;
    this.upstreamUrl = new URL(options.upstreamBaseUrl);
    this.defaultTenantId = options.defaultTenantId ?? "default_tenant";
    this.defaultSystemId = options.defaultSystemId;
    this.maxBodyBytes = options.maxBodyBytes ?? 50 * 1024 * 1024; // 50MB ceiling
    this.onSealed = options.onSealed;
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

  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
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
        res.writeHead(upstreamRes.statusCode ?? 500, upstreamRes.headers);

        const outputHasher = nodeCrypto.createHash("sha256");
        let responseBytes = 0;

        // Stream response directly to client with zero memory accumulation
        upstreamRes.on("data", (chunk: Buffer) => {
          responseBytes += chunk.length;
          outputHasher.update(chunk);
          res.write(chunk);
        });

        upstreamRes.on("end", async () => {
          res.end();
          const latencyMs = Date.now() - startTime;
          const inputHash = inputHasher.digest("hex");
          const outputHash = outputHasher.digest("hex");

          const statusCode = upstreamRes.statusCode ?? 500;
          const outcome = statusCode >= 200 && statusCode < 400 ? "ok" : "failed";

          // Asynchronous fail-open sealing onto AuditSink
          try {
            const sealed = await record(this.sink, {
              traceId,
              at: new Date(startTime).toISOString(),
              subjectId,
              tenantId,
              systemId,
              operation: "proxy_stream",
              summary: `${req.method ?? "POST"} ${req.url ?? "/"} -> ${statusCode} (${modelName}) [${responseBytes} bytes]`,
              outcome,
              provider: targetUrl.hostname,
              model: modelName,
              latencyMs,
              payloadProof: {
                inputHash,
                outputHash,
              },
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
        res.writeHead(502, { "Content-Type": "application/json" });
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
          res.writeHead(413, { "Content-Type": "application/json" });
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
}
