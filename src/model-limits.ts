/**
 * Limits on how often each AI feature may call the model: the control a customer who only uses models (no tools)
 * can still apply. Counts calls per minute and per day. It does NOT count tokens or cost: the gateway does not read usage
 * from the provider's answers, so a call that is huge counts the same as a call that is tiny.
 *
 * Counts are kept in memory and rebuilt from the last 24 hours of evidence when Witness starts, so a restart
 * does not give a feature a fresh allowance.
 */
export interface ModelLimit { readonly perMinute?: number; readonly perDay?: number }
/** Keyed by feature name (the x-system-id the app sends). "*" applies to every feature not listed, each counted on its own. */
export type ModelLimits = Readonly<Record<string, ModelLimit>>;

export interface LimitVerdict { readonly window: "minute" | "day"; readonly limit: number; readonly count: number; readonly retryAfterSec: number }

const MINUTE = 60_000;
const DAY = 86_400_000;

export function limitFor(limits: ModelLimits | undefined, feature: string): ModelLimit | undefined {
  if (!limits) return undefined;
  return limits[feature] ?? limits["*"];
}

export function validateModelLimits(v: unknown): string[] {
  if (v === undefined) return [];
  if (!v || typeof v !== "object" || Array.isArray(v)) return ["modelLimits must be an object like { \"summaries\": { \"perMinute\": 30, \"perDay\": 2000 } }"];
  const errors: string[] = [];
  for (const [feature, l] of Object.entries(v as Record<string, ModelLimit>)) {
    if (!/^[\w.@:-]{1,80}$/.test(feature) && feature !== "*") errors.push(`modelLimits "${feature}": the feature name may use letters, numbers and . _ - @ : only`);
    if (!l || typeof l !== "object") { errors.push(`modelLimits "${feature}" must be an object with perMinute and/or perDay`); continue; }
    if (l.perMinute === undefined && l.perDay === undefined) errors.push(`modelLimits "${feature}" needs perMinute and/or perDay`);
    for (const k of ["perMinute", "perDay"] as const) if (l[k] !== undefined && (!Number.isInteger(l[k]) || l[k]! < 1)) errors.push(`modelLimits "${feature}": ${k} must be a whole number above 0`);
    if (l.perMinute !== undefined && l.perDay !== undefined && l.perMinute! * 1440 < l.perDay!) errors.push(`modelLimits "${feature}": perDay (${l.perDay}) can never be reached with perMinute ${l.perMinute}`);
  }
  return errors;
}

export class ModelLimiter {
  private readonly calls = new Map<string, number[]>();
  private readonly now: () => number;
  constructor(now: () => number = Date.now) { this.now = now; }

  /** A call that happened (at start-up, from the evidence; or just now). */
  record(feature: string, atMs: number = this.now()): void {
    const list = this.calls.get(feature) ?? [];
    list.push(atMs);
    this.calls.set(feature, list);
  }

  private prune(feature: string): number[] {
    const cutoff = this.now() - DAY;
    const list = (this.calls.get(feature) ?? []).filter((t) => t > cutoff);
    this.calls.set(feature, list);
    return list;
  }

  /** The limit this call would break, or null. Does not count the call. */
  check(feature: string, limit: ModelLimit | undefined): LimitVerdict | null {
    if (!limit) return null;
    const list = this.prune(feature);
    const t = this.now();
    if (limit.perMinute !== undefined) {
      const inMinute = list.filter((x) => x > t - MINUTE);
      if (inMinute.length >= limit.perMinute) return { window: "minute", limit: limit.perMinute, count: inMinute.length, retryAfterSec: Math.max(1, Math.ceil((inMinute[0]! + MINUTE - t) / 1000)) };
    }
    if (limit.perDay !== undefined && list.length >= limit.perDay) {
      return { window: "day", limit: limit.perDay, count: list.length, retryAfterSec: Math.max(1, Math.ceil((list[0]! + DAY - t) / 1000)) };
    }
    return null;
  }
}
