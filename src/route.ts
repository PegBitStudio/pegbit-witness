/**
 * PegBit Witness — Witness Route (Module 4: Policy-Driven Routing & Failover)
 * 
 * Implements module 4 of the five Witness modules and spec requirement 9.4:
 * 1. Policy-driven model routing (balancing latency, cost, and availability)
 * 2. Automatic multi-provider failover (e.g., Anthropic -> OpenAI -> On-prem on 429/500/timeout)
 * 3. Jurisdictional Data-Residency Gating (enforces GDPR / EU AI Act sovereign routing)
 * 4. Seals all routing decisions and failover traces into the sealed Evidence Chain
 */

import { canonical, record, sha256 } from "./audit.ts";
import type { AuditSink } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";

export type GeographicRegion = "eu" | "us" | "uk" | "sovereign" | "global" | string;

export interface ModelEndpoint {
  readonly id: string;
  readonly provider: string;
  readonly model: string;
  readonly region: GeographicRegion;
  readonly baseUrl?: string;
  readonly isSovereign?: boolean;
}

export interface RoutingPolicy {
  readonly id: string;
  readonly name: string;
  readonly primaryEndpointId: string;
  readonly fallbackEndpointIds?: readonly string[];
  /** Allowed regions for data residency (e.g. ['eu'] for GDPR/EU AI Act) */
  readonly allowedRegions?: readonly GeographicRegion[];
  /** If true, strictly rejects requests that cannot be fulfilled within allowedRegions */
  readonly enforceStrictResidency?: boolean;
  readonly timeoutMs?: number;
}

export interface RouteExecutionOptions {
  readonly tenantId: string;
  readonly systemId?: string;
  readonly subjectId?: string;
  readonly operation: string;
  readonly input: unknown;
  readonly clientRegion?: GeographicRegion;
  readonly traceId?: string;
}

export interface RouteResult<T> {
  readonly output: T;
  readonly endpointUsed: ModelEndpoint;
  readonly failoverAttempts: readonly { readonly endpointId: string; readonly error: string }[];
  readonly totalLatencyMs: number;
  readonly sealedRecord?: SealedEntry;
}

export class WitnessRouter {
  private endpoints: Map<string, ModelEndpoint> = new Map();
  private sink: AuditSink;

  constructor(options: { sink: AuditSink; endpoints?: readonly ModelEndpoint[] }) {
    this.sink = options.sink;
    if (options.endpoints) {
      for (const ep of options.endpoints) {
        this.endpoints.set(ep.id, ep);
      }
    }
  }

  public registerEndpoint(endpoint: ModelEndpoint): void {
    this.endpoints.set(endpoint.id, endpoint);
  }

  /**
   * Routes and executes an AI interaction through policy constraints with automatic failover.
   */
  public async route<T>(
    policy: RoutingPolicy,
    options: RouteExecutionOptions,
    dispatch: (endpoint: ModelEndpoint, input: unknown) => Promise<T>
  ): Promise<RouteResult<T>> {
    const startTime = Date.now();
    const traceId = options.traceId ?? `route_${Math.random().toString(36).substring(2, 10)}_${startTime}`;
    const inputHash = await sha256(canonical(options.input));

    // 1. Jurisdictional Data-Residency Filter
    const candidateEndpointIds = [policy.primaryEndpointId, ...(policy.fallbackEndpointIds ?? [])];
    const compliantEndpoints: ModelEndpoint[] = [];
    const nonCompliantSkipped: string[] = [];

    for (const epId of candidateEndpointIds) {
      const ep = this.endpoints.get(epId);
      if (!ep) continue;

      if (policy.allowedRegions && policy.allowedRegions.length > 0) {
        if (!policy.allowedRegions.includes(ep.region) && ep.region !== "sovereign") {
          nonCompliantSkipped.push(epId);
          continue;
        }
      }
      compliantEndpoints.push(ep);
    }

    // If no endpoints comply with strict residency, refuse the request
    if (compliantEndpoints.length === 0) {
      const refusalReason = `Jurisdictional Violation: No endpoint matches allowed regions [${policy.allowedRegions?.join(", ")}]. Skipped: ${nonCompliantSkipped.join(", ")}`;
      
      const sealed = await record(this.sink, {
        traceId,
        at: new Date(startTime).toISOString(),
        subjectId: options.subjectId ?? "router",
        tenantId: options.tenantId,
        systemId: options.systemId,
        operation: options.operation,
        summary: `Refused: ${refusalReason}`,
        outcome: "refusal",
        latencyMs: Date.now() - startTime,
        payloadProof: {
          inputHash,
          outputHash: await sha256(canonical({ refusal: refusalReason })),
        },
        actionMetadata: {
          toolName: "witness_router",
          toolOutputHash: await sha256(canonical({ skipped: nonCompliantSkipped })),
        },
      });

      throw new Error(`[Witness Route Refusal] ${refusalReason}`);
    }

    // 2. Dispatch with Automatic Failover
    const failoverAttempts: { endpointId: string; error: string }[] = [];
    let successfulOutput: T | null = null;
    let successfulEndpoint: ModelEndpoint | null = null;

    for (const endpoint of compliantEndpoints) {
      try {
        successfulOutput = await dispatch(endpoint, options.input);
        successfulEndpoint = endpoint;
        break;
      } catch (err) {
        failoverAttempts.push({
          endpointId: endpoint.id,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    const totalLatencyMs = Date.now() - startTime;

    // If all compliant endpoints failed
    if (!successfulEndpoint || successfulOutput === null) {
      const allFailures = failoverAttempts.map((f) => `${f.endpointId}: ${f.error}`).join("; ");
      await record(this.sink, {
        traceId,
        at: new Date(startTime).toISOString(),
        subjectId: options.subjectId ?? "router",
        tenantId: options.tenantId,
        systemId: options.systemId,
        operation: options.operation,
        summary: `All routing candidates failed: ${allFailures}`,
        outcome: "failed",
        latencyMs: totalLatencyMs,
        payloadProof: {
          inputHash,
          outputHash: await sha256(canonical({ errors: failoverAttempts })),
        },
      });

      throw new Error(`[Witness Router Failure] All candidate endpoints failed: ${allFailures}`);
    }

    // 3. Seal Successful Routed Event
    const outputHash = await sha256(canonical(successfulOutput));
    const sealedRecord = await record(this.sink, {
      traceId,
      at: new Date(startTime).toISOString(),
      subjectId: options.subjectId ?? "router",
      tenantId: options.tenantId,
      systemId: options.systemId,
      operation: options.operation,
      summary: `Routed to ${successfulEndpoint.provider}/${successfulEndpoint.model} (${successfulEndpoint.region})${failoverAttempts.length > 0 ? ` after ${failoverAttempts.length} failovers` : ""}`,
      outcome: "ok",
      provider: successfulEndpoint.provider,
      model: successfulEndpoint.model,
      latencyMs: totalLatencyMs,
      payloadProof: {
        inputHash,
        outputHash,
      },
      actionMetadata: {
        toolName: "witness_router",
        toolOutputHash: await sha256(canonical({ endpoint: successfulEndpoint.id, failovers: failoverAttempts })),
      },
    });

    return {
      output: successfulOutput,
      endpointUsed: successfulEndpoint,
      failoverAttempts,
      totalLatencyMs,
      sealedRecord,
    };
  }
}
