/**
 * PegBit Witness — OpenAI Drop-in SDK Wrapper (TypeScript / Node.js)
 * 
 * Intercepts official OpenAI SDK calls with zero application refactoring:
 * ```typescript
 * import OpenAI from "openai";
 * import { wrapOpenAI } from "@pegbit/witness";
 * 
 * const openai = wrapOpenAI(new OpenAI(), {
 *   sink: fileSink,
 *   tenantId: "bank_corp",
 *   systemId: "sys_underwriter"
 * });
 * 
 * // Normal OpenAI usage - automatically sealed into SHA-256 chain!
 * const response = await openai.chat.completions.create({ ... });
 * ```
 */

import { canonical, record, sha256 } from "../audit.ts";
import type { AuditSink } from "../audit.ts";
import type { SealedEntry } from "../contract.ts";

export interface WrapOpenAIOptions {
  readonly sink: AuditSink;
  readonly tenantId: string;
  readonly systemId?: string;
  readonly subjectId?: string;
  readonly strictMode?: boolean;
  readonly onSealed?: (entry: SealedEntry) => void;
}

export function wrapOpenAI<T extends object>(client: T, options: WrapOpenAIOptions): T {
  const handler: ProxyHandler<any> = {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);

      // Intercept chat.completions.create
      if (prop === "chat") {
        return new Proxy(value, {
          get(chatTarget, chatProp) {
            const chatVal = Reflect.get(chatTarget, chatProp);
            if (chatProp === "completions") {
              return new Proxy(chatVal, {
                get(compTarget, compProp) {
                  const compVal = Reflect.get(compTarget, compProp);
                  if (compProp === "create" && typeof compVal === "function") {
                    return async function (...args: any[]) {
                      const startTime = Date.now();
                      const params = args[0] ?? {};
                      const model = params.model ?? "openai_unknown";
                      const traceId = `openai_${Math.random().toString(36).substring(2, 10)}_${startTime}`;
                      const inputHash = await sha256(canonical(params));

                      let result: any;
                      let outcome: "ok" | "failed" = "ok";
                      let errorDetails: string | undefined;

                      try {
                        result = await compVal.apply(compTarget, args);
                      } catch (err) {
                        outcome = "failed";
                        errorDetails = err instanceof Error ? err.message : String(err);
                        
                        // Asynchronously seal failed attempt
                        record(options.sink, {
                          traceId,
                          at: new Date(startTime).toISOString(),
                          subjectId: options.subjectId ?? "openai_client",
                          tenantId: options.tenantId,
                          systemId: options.systemId,
                          operation: "chat_completion",
                          summary: `Failed OpenAI Call (${model}): ${errorDetails}`,
                          outcome: "failed",
                          provider: "openai",
                          model,
                          latencyMs: Date.now() - startTime,
                          payloadProof: {
                            inputHash,
                            outputHash: await sha256(canonical({ error: errorDetails })),
                          },
                        }).catch(() => {});

                        throw err;
                      }

                      const latencyMs = Date.now() - startTime;

                      // Check if response is an AsyncIterable stream
                      if (result && typeof result[Symbol.asyncIterator] === "function") {
                        return interceptAsyncStream(result, {
                          traceId,
                          startTime,
                          model,
                          inputHash,
                          options,
                        });
                      }

                      // Standard non-streaming JSON response
                      const outputHash = await sha256(canonical(result));
                      const promptTokens = result?.usage?.prompt_tokens ?? 0;
                      const completionTokens = result?.usage?.completion_tokens ?? 0;

                      record(options.sink, {
                        traceId,
                        at: new Date(startTime).toISOString(),
                        subjectId: options.subjectId ?? "openai_client",
                        tenantId: options.tenantId,
                        systemId: options.systemId,
                        operation: "chat_completion",
                        summary: `OpenAI ${model} Completion (${promptTokens + completionTokens} tokens)`,
                        outcome: "ok",
                        provider: "openai",
                        model,
                        latencyMs,
                        usage: {
                          promptTokens,
                          completionTokens,
                          totalTokens: promptTokens + completionTokens,
                        },
                        payloadProof: {
                          inputHash,
                          outputHash,
                        },
                      })
                        .then((sealed) => {
                          if (options.onSealed) options.onSealed(sealed);
                        })
                        .catch((err) => {
                          if (options.strictMode) throw err;
                          console.warn("[Witness Warning] Sealing failed:", err);
                        });

                      return result;
                    };
                  }
                  return compVal;
                },
              });
            }
            return chatVal;
          },
        });
      }

      return value;
    },
  };

  return new Proxy(client, handler);
}

async function* interceptAsyncStream(
  stream: AsyncIterable<any>,
  ctx: {
    traceId: string;
    startTime: number;
    model: string;
    inputHash: string;
    options: WrapOpenAIOptions;
  }
) {
  const accumulatedChunks: any[] = [];

  for await (const chunk of stream) {
    accumulatedChunks.push(chunk);
    yield chunk;
  }

  const latencyMs = Date.now() - ctx.startTime;
  const outputHash = await sha256(canonical(accumulatedChunks));

  record(ctx.options.sink, {
    traceId: ctx.traceId,
    at: new Date(ctx.startTime).toISOString(),
    subjectId: ctx.options.subjectId ?? "openai_client",
    tenantId: ctx.options.tenantId,
    systemId: ctx.options.systemId,
    operation: "chat_stream",
    summary: `OpenAI ${ctx.model} Stream (${accumulatedChunks.length} chunks)`,
    outcome: "ok",
    provider: "openai",
    model: ctx.model,
    latencyMs,
    payloadProof: {
      inputHash: ctx.inputHash,
      outputHash,
    },
  })
    .then((sealed) => {
      if (ctx.options.onSealed) ctx.options.onSealed(sealed);
    })
    .catch((err) => {
      console.warn("[Witness Warning] Stream sealing failed:", err);
    });
}
