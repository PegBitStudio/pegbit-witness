/**
 * PegBit Witness — LangChain & LangGraph Callback Handler (TypeScript)
 * 
 * Drop-in callback handler for enterprise agentic workflows:
 * ```typescript
 * import { WitnessLangChainCallback } from "@pegbit/witness";
 * 
 * const callback = new WitnessLangChainCallback({
 *   sink: fileSink,
 *   tenantId: "health_network",
 *   systemId: "sys_agent_triage"
 * });
 * 
 * const model = new ChatOpenAI({ callbacks: [callback] });
 * ```
 */

import { canonical, record, sha256 } from "../audit.ts";
import type { AuditSink } from "../audit.ts";
import type { SealedEntry } from "../contract.ts";

export interface LangChainCallbackOptions {
  readonly sink: AuditSink;
  readonly tenantId: string;
  readonly systemId?: string;
  readonly subjectId?: string;
  readonly onSealed?: (entry: SealedEntry) => void;
}

export class WitnessLangChainCallback {
  private sink: AuditSink;
  private tenantId: string;
  private systemId?: string;
  private subjectId: string;
  private onSealed?: (entry: SealedEntry) => void;
  private runTimestamps: Map<string, number> = new Map();

  constructor(options: LangChainCallbackOptions) {
    this.sink = options.sink;
    this.tenantId = options.tenantId;
    this.systemId = options.systemId;
    this.subjectId = options.subjectId ?? "langchain_agent";
    this.onSealed = options.onSealed;
  }

  public async handleLLMStart(llm: { name?: string }, prompts: string[], runId: string): Promise<void> {
    this.runTimestamps.set(runId, Date.now());
  }

  public async handleLLMEnd(output: { generations?: any[][]; llmOutput?: any }, runId: string): Promise<void> {
    const startTime = this.runTimestamps.get(runId) ?? Date.now();
    const latencyMs = Date.now() - startTime;
    this.runTimestamps.delete(runId);

    const inputHash = await sha256(canonical({ runId, outputType: "llm_generation" }));
    const outputHash = await sha256(canonical(output));

    const tokenUsage = output?.llmOutput?.tokenUsage ?? {};

    record(this.sink, {
      traceId: runId,
      at: new Date(startTime).toISOString(),
      subjectId: this.subjectId,
      tenantId: this.tenantId,
      systemId: this.systemId,
      operation: "agent_llm_step",
      summary: `LangChain LLM Step (run ${runId.substring(0, 8)})`,
      outcome: "ok",
      latencyMs,
      usage: tokenUsage.totalTokens ? {
        promptTokens: tokenUsage.promptTokens ?? 0,
        completionTokens: tokenUsage.completionTokens ?? 0,
        totalTokens: tokenUsage.totalTokens,
      } : undefined,
      payloadProof: {
        inputHash,
        outputHash,
      },
    }).then((sealed) => {
      if (this.onSealed) this.onSealed(sealed);
    }).catch(() => {});
  }

  public async handleToolStart(tool: { name: string }, input: string, runId: string): Promise<void> {
    this.runTimestamps.set(runId, Date.now());
  }

  public async handleToolEnd(output: string, runId: string): Promise<void> {
    const startTime = this.runTimestamps.get(runId) ?? Date.now();
    const latencyMs = Date.now() - startTime;
    this.runTimestamps.delete(runId);

    const inputHash = await sha256(canonical({ runId, type: "tool_invocation" }));
    const outputHash = await sha256(canonical(output));

    record(this.sink, {
      traceId: runId,
      at: new Date(startTime).toISOString(),
      subjectId: this.subjectId,
      tenantId: this.tenantId,
      systemId: this.systemId,
      operation: "agent_tool_call",
      summary: `Tool Execution [${runId.substring(0, 8)}]`,
      outcome: "ok",
      latencyMs,
      payloadProof: {
        inputHash,
        outputHash,
      },
    }).then((sealed) => {
      if (this.onSealed) this.onSealed(sealed);
    }).catch(() => {});
  }

  public async handleLLMError(err: Error, runId: string): Promise<void> {
    const startTime = this.runTimestamps.get(runId) ?? Date.now();
    this.runTimestamps.delete(runId);

    record(this.sink, {
      traceId: runId,
      at: new Date(startTime).toISOString(),
      subjectId: this.subjectId,
      tenantId: this.tenantId,
      systemId: this.systemId,
      operation: "agent_llm_step",
      summary: `LangChain Step Failed: ${err.message}`,
      outcome: "failed",
      latencyMs: Date.now() - startTime,
      payloadProof: {
        inputHash: await sha256(runId),
        outputHash: await sha256(err.message),
      },
    }).catch(() => {});
  }
}
