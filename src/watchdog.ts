/**
 * The outside alarm.
 *
 * Witness cannot report its own death. The watchdog runs somewhere else (a
 * different machine, ideally a different account), checks Witness on a
 * schedule, and raises an alert when something that should be happening is
 * not: Witness unreachable, evidence failing to verify, timestamps or
 * off-server copies falling behind, the record going quiet, or an agent that
 * normally works going silent. Each problem is alerted once, and again when it
 * clears.
 *
 * The heartbeat is the reverse: Witness itself pings an outside uptime service
 * (Healthchecks.io, Better Stack, Cronitor, UptimeRobot and similar) every
 * minute, and that service alerts when the pings stop.
 */

import type { AlertDispatcher, WitnessAlert } from "./alerts.ts";

export interface WatchdogOptions {
  readonly server: string;
  /** An auditor key: the watchdog only reads. */
  readonly apiKey?: string;
  readonly workspace?: string;
  /** Alert when the newest record is older than this (minutes). Off unless set: some systems are quiet at night. */
  readonly quietAfterMin?: number;
  /** Alert when an agent seen before has done nothing for this long (minutes). Off unless set. */
  readonly agentQuietAfterMin?: number;
  /** Alert when entries wait this long for a timestamp (minutes). Default 15. */
  readonly anchorLateAfterMin?: number;
  /** Failed checks in a row before "unreachable" is raised. Default 2. */
  readonly unreachableAfter?: number;
  readonly alerts: AlertDispatcher;
  readonly log?: (line: string) => void;
  readonly fetchImpl?: typeof fetch;
}

export interface Problem { readonly key: string; readonly severity: "critical" | "warning"; readonly title: string; readonly detail: string }

export class Watchdog {
  private readonly open = new Map<string, Problem>();
  private failures = 0;
  private readonly o: WatchdogOptions;

  constructor(options: WatchdogOptions) {
    this.o = options;
  }

  /** Problems currently raised. */
  problems(): Problem[] { return [...this.open.values()]; }

  /** One round of checks. Returns what is wrong now. */
  async check(now = Date.now()): Promise<Problem[]> {
    const found = await this.look(now);
    for (const p of found) {
      if (!this.open.has(p.key)) {
        this.open.set(p.key, p);
        await this.alert(p, false);
      }
    }
    for (const [key, p] of this.open) {
      if (!found.some((f) => f.key === key)) {
        this.open.delete(key);
        await this.alert(p, true);
      }
    }
    return found;
  }

  private async look(now: number): Promise<Problem[]> {
    const f = this.o.fetchImpl ?? fetch;
    const base = this.o.server.replace(/\/$/, "");
    const q = this.o.workspace ? `?workspace=${encodeURIComponent(this.o.workspace)}` : "";
    const headers: Record<string, string> = this.o.apiKey ? { Authorization: `Bearer ${this.o.apiKey}` } : {};
    let status: Record<string, any>;
    let verify: Record<string, any>;
    try {
      const health = await f(`${base}/api/health`, { signal: AbortSignal.timeout(10_000) });
      if (!health.ok) throw new Error(`health check returned ${health.status}`);
      const s = await f(`${base}/api/status${q}`, { headers, signal: AbortSignal.timeout(15_000) });
      if (!s.ok) throw new Error(`status returned ${s.status}${s.status === 401 || s.status === 403 ? " (check the watchdog's key)" : ""}`);
      status = await s.json() as Record<string, any>;
      const v = await f(`${base}/api/verify${q}`, { headers, signal: AbortSignal.timeout(120_000) });
      if (!v.ok) throw new Error(`verify returned ${v.status}`);
      verify = await v.json() as Record<string, any>;
      this.failures = 0;
    } catch (err) {
      this.failures++;
      // While Witness can't be reached nothing else can be known, so earlier problems stay open rather than "resolving".
      const earlier = [...this.open.values()].filter((p) => p.key !== "unreachable");
      if (this.failures < (this.o.unreachableAfter ?? 2)) return earlier;
      return [...earlier, { key: "unreachable", severity: "critical", title: "Witness is unreachable", detail: `${this.failures} checks in a row failed: ${(err as Error).message}. AI agents set up fail-safe are stopped; any that fall back to calling the AI directly are now unrecorded.` }];
    }

    const out: Problem[] = [];
    if (!verify.ok) {
      const bad = verify.chain?.ok === false ? `chain broken at entry ${verify.chain.brokenAt ?? "?"}: ${verify.chain.failureReason ?? ""}` : (verify.anchors ?? []).find((a: any) => !a.ok)?.reason ?? "a check failed";
      out.push({ key: "verify", severity: "critical", title: "Evidence failed verification", detail: `The record may have been altered: ${bad}` });
    }
    const lateMin = this.o.anchorLateAfterMin ?? 15;
    const lastAnchorAt = status.lastAnchor?.anchoredAt ? Date.parse(status.lastAnchor.anchoredAt) : null;
    const lastEntryAt = status.lastEntryAt ? Date.parse(status.lastEntryAt) : null;
    if ((verify.unanchoredEntries ?? 0) > 0 && lastEntryAt !== null && (lastAnchorAt === null || now - Math.max(lastAnchorAt, 0) > lateMin * 60_000) && now - lastEntryAt > lateMin * 60_000) {
      out.push({ key: "anchors", severity: "warning", title: "Timestamps have stopped", detail: `${verify.unanchoredEntries} entries have waited over ${lateMin} minutes for an independent timestamp.` });
    }
    for (const c of status.receiptCopies ?? []) {
      if (c.lastError || c.behind > 1) out.push({ key: `copies:${c.target}`, severity: "warning", title: "Off-server receipt copies are behind", detail: `${c.target}: ${c.lastError ?? `${c.behind} receipts waiting`}` });
    }
    if (this.o.quietAfterMin && lastEntryAt !== null && now - lastEntryAt > this.o.quietAfterMin * 60_000) {
      out.push({ key: "quiet", severity: "warning", title: "Witness has recorded nothing recently", detail: `Nothing recorded for ${Math.round((now - lastEntryAt) / 60_000)} minutes. Agents may be sending their AI requests around Witness, or have stopped.` });
    }
    if (this.o.agentQuietAfterMin) {
      for (const [agent, at] of Object.entries((status.agentsLastSeen ?? {}) as Record<string, string>)) {
        const idle = now - Date.parse(at);
        if (idle > this.o.agentQuietAfterMin * 60_000) out.push({ key: `agent:${agent}`, severity: "warning", title: `${agent} has gone silent`, detail: `No activity from ${agent} for ${Math.round(idle / 60_000)} minutes. It may have stopped, or be acting around Witness.` });
      }
    }
    return out;
  }

  private async alert(p: Problem, cleared: boolean): Promise<void> {
    const at = new Date().toISOString();
    const alert: WitnessAlert = {
      id: `watchdog_${p.key}_${cleared ? "ok" : "raised"}_${at}`,
      at,
      severity: cleared ? "warning" : p.severity,
      title: cleared ? `Resolved: ${p.title}` : p.title,
      detail: cleared ? `No longer seen by the watchdog. Was: ${p.detail}` : p.detail,
      operation: "watchdog",
      agentId: p.key.startsWith("agent:") ? p.key.slice(6) : "witness",
      sessionId: "watchdog",
      tenantId: this.o.workspace ?? "witness",
      riskScore: cleared ? 0 : p.severity === "critical" ? 95 : 50,
      findings: [],
      evidence: { seq: -1, hash: "none" },
    };
    (this.o.log ?? console.log)(`[Watchdog] ${alert.title}: ${alert.detail}`);
    await this.o.alerts.send(alert).catch((e) => (this.o.log ?? console.log)(`[Watchdog] Could not send the alert: ${(e as Error).message}`));
  }
}

/** Ping an outside uptime service; it alerts if the pings stop. */
export function startHeartbeat(url: string, intervalSec: number, payload: () => Promise<unknown>, log: (l: string) => void): NodeJS.Timeout {
  const beat = async () => {
    try {
      const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(await payload()), signal: AbortSignal.timeout(10_000) });
      if (!res.ok) log(`[Heartbeat] ${url.replace(/\/\/[^/]+/, "//…")} answered ${res.status}`);
    } catch (e) {
      log(`[Heartbeat] Could not reach the uptime service: ${(e as Error).message}`);
    }
  };
  void beat();
  const t = setInterval(() => void beat(), intervalSec * 1000);
  t.unref();
  return t;
}
