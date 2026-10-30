/**
 * PegBit Witness — Client SDK & Transparent Wrapper
 * 
 * Provides a drop-in client wrapper for LLM requests with:
 * 1. Automatic Zero-Knowledge Split-Plane hashing (SHA-256 of inputs & outputs)
 * 2. Asynchronous non-blocking sealing onto an AuditSink
 * 3. Fail-open resilience (audit recording failures never crash production traffic unless strictMode is enabled)
 */

import { canonical, record, sha256 } from "./audit.ts";
import type { AuditSink } from "./audit.ts";
import type { AuditEntry, SealedEntry } from "./contract.ts";

export interface WitnessClientOptions {
  readonly sink: AuditSink;
  readonly tenantId: string;
  readonly systemId?: string;
  readonly subjectId?: string;
  /**
   * If true, throws an error if sealing the audit record fails.
   * If false (default), logs a warning and allows the AI interaction to succeed (fail-open).
   */
  readonly strictMode?: boolean;
}

export interface WrapExecutionOptions {
  readonly operation: string;
  readonly provider: string;
  readonly model: string;
  readonly input: unknown;
  readonly subjectId?: string;
  readonly summary?: string;
  readonly traceId?: string;
}

export interface ExecutionResult<T> {
  readonly output: T;
  readonly latencyMs: number;
  readonly sealedRecord?: SealedEntry;
}

export class WitnessClient {
  private sink: AuditSink;
  private tenantId: string;
  private systemId?: string;
  private defaultSubjectId: string;
  private strictMode: boolean;

  constructor(options: WitnessClientOptions) {
    this.sink = options.sink;
    this.tenantId = options.tenantId;
    this.systemId = options.systemId;
    this.defaultSubjectId = options.subjectId ?? "system";
    this.strictMode = options.strictMode ?? false;
  }

  /**
   * Wraps an asynchronous LLM or tool execution, sealing it into the evidence chain.
   */
  public async execute<T>(
    options: WrapExecutionOptions,
    action: () => Promise<T>
  ): Promise<ExecutionResult<T>> {
    const startTime = Date.now();
    const traceId = options.traceId ?? `trace_${Math.random().toString(36).substring(2, 11)}_${Date.now()}`;
    const canonicalInput = canonical(options.input);
    const inputHash = await sha256(canonicalInput);

    let output: T;
    let outcome: "ok" | "failed" = "ok";

    try {
      output = await action();
    } catch (err) {
      outcome = "failed";
      const latencyMs = Date.now() - startTime;
      const errorSummary = err instanceof Error ? err.message : String(err);

      // Record failed execution
      await this.recordEvent({
        traceId,
        at: new Date(startTime).toISOString(),
        subjectId: options.subjectId ?? this.defaultSubjectId,
        tenantId: this.tenantId,
        systemId: this.systemId,
        operation: options.operation,
        summary: options.summary ?? `Failed ${options.operation} call: ${errorSummary}`,
        outcome: "failed",
        provider: options.provider,
        model: options.model,
        latencyMs,
        payloadProof: {
          inputHash,
          outputHash: await sha256(canonical({ error: errorSummary })),
        },
      });

      throw err;
    }

    const latencyMs = Date.now() - startTime;
    const canonicalOutput = canonical(output);
    const outputHash = await sha256(canonicalOutput);

    const sealedRecord = await this.recordEvent({
      traceId,
      at: new Date(startTime).toISOString(),
      subjectId: options.subjectId ?? this.defaultSubjectId,
      tenantId: this.tenantId,
      systemId: this.systemId,
      operation: options.operation,
      summary: options.summary ?? `${options.provider}/${options.model} generation`,
      outcome,
      provider: options.provider,
      model: options.model,
      latencyMs,
      payloadProof: {
        inputHash,
        outputHash,
      },
    });

    return {
      output,
      latencyMs,
      sealedRecord,
    };
  }

  private async recordEvent(entry: AuditEntry): Promise<SealedEntry | undefined> {
    try {
      return await record(this.sink, entry);
    } catch (err) {
      if (this.strictMode) {
        throw new Error(`[Witness StrictMode] Audit record sealing failed: ${err}`);
      }
      // Fail-open: emit non-fatal diagnostic warning
      console.warn(`[Witness Warning] Failed to seal audit record asynchronously:`, err);
      return undefined;
    }
  }
}
