/**
 * Watching Witness's own health from the inside: records that stop arriving, and a provider key that stops working.
 *
 * Silence is the symptom of an app that has gone around Witness (a fallback to calling the AI directly, a changed
 * gateway address or key) or of an app that has stopped. Neither shows up as an error anywhere. This tells people.
 * It cannot tell anyone Witness itself is down: for that, use the outside alarm (WITNESS_HEARTBEAT_URL, witness watchdog).
 */
import type { AlertSeverity, AlertDispatcher, WitnessAlert } from "./alerts.ts";
import type { SealedEntry } from "./contract.ts";
import { keyShapeProblem, probeProviderKey, providerKind, providerName, type ProviderKind } from "./provider-key.ts";

// ── Silence rules ───────────────────────────────────────────────────────────

export interface SilenceRule { readonly afterMinutes: number; readonly fromHourUtc?: number; readonly toHourUtc?: number }

/**
 * "60@23-6,360" means: 60 minutes of silence matters between 23:00 and 06:00 UTC, and 360 minutes the rest of the day.
 * A plain "180" is one limit for the whole day. Throws a plain message if it cannot be read.
 */
export function parseSilenceRules(text: string): SilenceRule[] {
  const rules: SilenceRule[] = [];
  for (const part of text.split(",").map((p) => p.trim()).filter(Boolean)) {
    const m = /^(\d{1,5})(?:@(\d{1,2})-(\d{1,2}))?$/.exec(part);
    if (!m) throw new Error(`Cannot read "${part}". Use minutes, optionally with UTC hours: 60@23-6,360`);
    const afterMinutes = Number(m[1]);
    if (afterMinutes < 1) throw new Error(`"${part}": the limit must be at least 1 minute`);
    if (m[2] === undefined) { rules.push({ afterMinutes }); continue; }
    const from = Number(m[2]);
    const to = Number(m[3]);
    if (from > 23 || to > 24) throw new Error(`"${part}": hours run from 0 to 23 (UTC)`);
    rules.push({ afterMinutes, fromHourUtc: from, toHourUtc: to });
  }
  if (!rules.length) throw new Error("Give at least one limit in minutes, for example 180");
  return rules;
}

/** The limit in force at this moment: the first rule whose hours include now, else the one without hours. */
export function silenceThreshold(rules: readonly SilenceRule[], now: Date): number | null {
  const hour = now.getUTCHours();
  for (const r of rules) {
    if (r.fromHourUtc === undefined || r.toHourUtc === undefined) continue;
    const inside = r.fromHourUtc <= r.toHourUtc ? hour >= r.fromHourUtc && hour < r.toHourUtc : hour >= r.fromHourUtc || hour < r.toHourUtc;
    if (inside) return r.afterMinutes;
  }
  return rules.find((r) => r.fromHourUtc === undefined)?.afterMinutes ?? null;
}

/** Calls that came from an app, as opposed to people using the console or Witness's own bookkeeping. */
export function isTrafficOperation(operation: string): boolean {
  return /^(model_|proxy_|tool_|content_|vendor_|approval_)/.test(operation) || operation === "ask" || operation === "prompt_completion";
}

/** An alert about Witness itself rather than about an agent. Fits every destination (Slack, Teams, email, webhook...). */
export function operationalAlert(input: { id: string; severity: AlertSeverity; title: string; detail: string; operation: string; tenantId: string; systemId?: string; evidence: { seq: number; hash: string }; dashboardUrl?: string }): WitnessAlert {
  return {
    id: input.id, at: new Date().toISOString(), severity: input.severity, title: input.title, detail: input.detail, operation: input.operation,
    agentId: "witness", sessionId: "operations", tenantId: input.tenantId, ...(input.systemId ? { systemId: input.systemId } : {}),
    riskScore: 0, findings: [], evidence: input.evidence, ...(input.dashboardUrl ? { dashboardUrl: input.dashboardUrl } : {}),
  };
}

// ── The monitor ─────────────────────────────────────────────────────────────

export interface MonitorOptions {
  readonly workspaceId: string;
  readonly alerts: AlertDispatcher;
  readonly log: (line: string) => void;
  readonly tenantId: () => string;
  readonly systemId: () => string | undefined;
  readonly tip: () => { seq: number; hash: string };
  readonly dashboardUrl?: string;
  readonly silenceRules?: readonly SilenceRule[];
  readonly checkEverySec?: number;
  /** The gateway's own provider key, when it holds one. */
  readonly provider?: { readonly upstream: string; readonly key: string; readonly kind?: string; readonly fetch?: typeof fetch };
  readonly now?: () => Date;
}

export interface ProviderKeyStatus {
  readonly configured: boolean;
  readonly provider?: string;
  /** Set when the key cannot be right for this provider (found without any network call). */
  readonly problem?: string;
  readonly state: "unchecked" | "ok" | "rejected" | "unknown";
  readonly checkedAt?: string;
  readonly lastRejectedAt?: string;
  readonly rejectedCalls: number;
}

export class OperationalMonitor {
  private readonly o: MonitorOptions;
  private readonly startedAt: number;
  private lastTrafficAt = 0;
  private alerted = false;
  private silentSince: number | null = null;
  private timer?: NodeJS.Timeout;
  private key: { problem?: string; state: ProviderKeyStatus["state"]; checkedAt?: string; lastRejectedAt?: string; rejectedCalls: number; alertedAt: number };
  private readonly kind: ProviderKind;

  constructor(options: MonitorOptions) {
    this.o = options;
    this.startedAt = (options.now?.() ?? new Date()).getTime();
    this.kind = options.provider ? providerKind(options.provider.upstream, options.provider.kind) : "unknown";
    this.key = { state: "unchecked", rejectedCalls: 0, alertedAt: 0 };
  }

  private now(): Date { return this.o.now?.() ?? new Date(); }

  /** Feed every entry, including the ones already on disk at start-up, so silence counts from the real last call. */
  seed(entry: SealedEntry): void {
    if (!isTrafficOperation(entry.operation)) return;
    const t = Date.parse(entry.at);
    if (Number.isFinite(t) && t > this.lastTrafficAt) this.lastTrafficAt = t;
  }

  /** A new entry was sealed. Traffic ends a silence, and says so. */
  onSealed(entry: SealedEntry): void {
    if (!isTrafficOperation(entry.operation)) return;
    this.lastTrafficAt = Math.max(this.lastTrafficAt, Date.parse(entry.at) || this.now().getTime());
    if (this.alerted) {
      const minutes = this.silentSince ? Math.round((this.now().getTime() - this.silentSince) / 60_000) : 0;
      this.alerted = false;
      this.silentSince = null;
      this.send("silence_ended", "warning", "Records are arriving again", `Records from your AI apps resumed after about ${minutes} minutes without any.`);
    }
  }

  start(): void {
    if (this.o.silenceRules?.length && !this.timer) {
      if (this.o.alerts.size === 0) this.o.log(`[${this.o.workspaceId}] [Monitor] The silence alert is on, but no alert destination is set up, so nobody will be told. Set WITNESS_SLACK_WEBHOOK, WITNESS_TEAMS_WEBHOOK, WITNESS_ALERT_EMAIL or another destination.`);
      this.timer = setInterval(() => this.check(), Math.max(1, this.o.checkEverySec ?? 60) * 1000);
      this.timer.unref();
    }
    this.checkProviderKey();
  }

  stop(): void { if (this.timer) clearInterval(this.timer); this.timer = undefined; }

  /** One look at the clock. Public so tests need not wait a minute. */
  check(): void {
    const rules = this.o.silenceRules;
    if (!rules?.length) return;
    const limit = silenceThreshold(rules, this.now());
    if (limit === null) return;
    const reference = this.lastTrafficAt || this.startedAt;
    const quietMinutes = (this.now().getTime() - reference) / 60_000;
    if (quietMinutes < limit || this.alerted) return;
    this.alerted = true;
    this.silentSince = reference;
    this.send("silence", "warning", "No records from your AI apps", `Nothing from your apps has been recorded for ${Math.round(quietMinutes)} minutes (the limit at this hour is ${limit}). If they normally send traffic, they may be going around Witness (for example by falling back to calling the AI directly), or the gateway address or key may have changed. Check the apps' settings and the console.`);
  }

  silenceStatus() {
    const rules = this.o.silenceRules;
    if (!rules?.length) return { enabled: false as const };
    return {
      enabled: true as const,
      limitMinutesNow: silenceThreshold(rules, this.now()),
      lastTrafficAt: this.lastTrafficAt ? new Date(this.lastTrafficAt).toISOString() : null,
      silent: this.alerted,
      ...(this.silentSince ? { since: new Date(this.silentSince).toISOString() } : {}),
    };
  }

  // ── The provider key ──────────────────────────────────────────────────────

  providerKeyStatus(): ProviderKeyStatus {
    const p = this.o.provider;
    if (!p) return { configured: false, state: "unchecked", rejectedCalls: 0 };
    return {
      configured: true, provider: providerName(this.kind), ...(this.key.problem ? { problem: this.key.problem } : {}), state: this.key.state,
      ...(this.key.checkedAt ? { checkedAt: this.key.checkedAt } : {}), ...(this.key.lastRejectedAt ? { lastRejectedAt: this.key.lastRejectedAt } : {}), rejectedCalls: this.key.rejectedCalls,
    };
  }

  /** At start-up: the shape of the key (no network), then the provider's own answer (a free call, after a short wait). */
  private checkProviderKey(): void {
    const p = this.o.provider;
    if (!p) return;
    const problem = keyShapeProblem(this.kind, p.key);
    if (problem) {
      this.key.problem = problem;
      this.o.log(`[${this.o.workspaceId}] [Monitor] WARNING: the AI provider key held by the gateway looks wrong. ${problem} Calls through the gateway will fail until it is fixed.`);
      this.send("provider_key_shape", "critical", "The AI provider key in Witness looks wrong", `${problem} Calls through the gateway will fail until the key is fixed.`);
    }
    if (this.kind === "unknown") return;
    const probe = setTimeout(() => {
      void probeProviderKey({ upstream: p.upstream, key: p.key, kind: this.kind, ...(p.fetch ? { fetch: p.fetch } : {}) }).then((r) => {
        this.key.state = r.state;
        this.key.checkedAt = new Date().toISOString();
        if (r.state === "rejected") this.keyRejected(r.status ?? 401, "when Witness started");
        else if (r.state === "ok") this.o.log(`[${this.o.workspaceId}] [Monitor] The AI provider accepted the gateway's key.`);
      });
    }, 1500);
    probe.unref();
  }

  /** The provider refused the key during a real call. Counted every time, told to people at most once an hour. */
  providerKeyRejected(status: number): void {
    this.key.rejectedCalls++;
    this.keyRejected(status, "on a live call");
  }

  private keyRejected(status: number, when: string): void {
    this.key.state = "rejected";
    this.key.lastRejectedAt = new Date().toISOString();
    if (this.now().getTime() - this.key.alertedAt < 3_600_000) return;
    this.key.alertedAt = this.now().getTime();
    const detail = `${providerName(this.kind)} refused the key that Witness's gateway holds (answer ${status}, ${when}). The key is wrong, revoked or out of credit. Calls through the gateway fail until it is replaced. An app that falls back to calling the AI directly may be hiding this: check the gateway's key in the settings.`;
    this.o.log(`[${this.o.workspaceId}] [Monitor] ${detail}`);
    this.send("provider_key_rejected", "critical", "The AI provider refused Witness's key", detail);
  }

  private send(kind: string, severity: AlertSeverity, title: string, detail: string): void {
    const tip = this.o.tip();
    const alert = operationalAlert({ id: `${kind}:${this.now().toISOString()}`, severity, title, detail, operation: kind, tenantId: this.o.tenantId(), ...(this.o.systemId() ? { systemId: this.o.systemId()! } : {}), evidence: tip, ...(this.o.dashboardUrl ? { dashboardUrl: this.o.dashboardUrl } : {}) });
    void this.o.alerts.send(alert).catch(() => undefined);
  }
}
