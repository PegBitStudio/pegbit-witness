/**
 * PegBit Witness — Alerts to the tools security teams already run.
 *
 * Every security event the guard seals (a blocked action, a detected
 * injection, a frozen agent, a request for human approval) becomes an alert
 * and is delivered to each configured destination: Slack, Microsoft Teams,
 * Splunk (HTTP Event Collector), any SIEM that takes CEF over syslog
 * (Microsoft Sentinel, QRadar, ArcSight), a generic JSON webhook, or a
 * JSON-lines file for a log forwarder.
 *
 * Alerting never blocks enforcement. The decision is already sealed when the
 * alert goes out; a destination that is down is retried and then logged.
 */

import dgram from "node:dgram";
import fsp from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { SealedEntry, SecurityFinding } from "./contract.ts";

export type AlertSeverity = "warning" | "critical";

export interface WitnessAlert {
  /** The evidence entry's hash: stable, so a destination can de-duplicate. */
  readonly id: string;
  readonly at: string;
  readonly severity: AlertSeverity;
  readonly title: string;
  readonly detail: string;
  readonly operation: string;
  readonly agentId: string;
  readonly sessionId: string;
  readonly tool?: string;
  readonly tenantId: string;
  readonly systemId?: string;
  readonly riskScore: number;
  readonly findings: readonly SecurityFinding[];
  /** Where the alert is proven: position and hash in the evidence chain. */
  readonly evidence: { readonly seq: number; readonly hash: string };
  readonly dashboardUrl?: string;
}

export interface AlertDestination {
  readonly name: string;
  send(alert: WitnessAlert): Promise<void>;
}

/** Rogue-agent containment findings, named for the people receiving the alert. */
const CONTAINMENT_TITLES: Record<string, string> = {
  "containment.defense_evasion": "Evidence tampering blocked",
  "containment.self_modification": "Self-modification blocked",
  "containment.persistence": "Persistence attempt blocked",
  "containment.spawn": "Background job blocked",
  "limits.rate_exceeded": "Rate limit reached",
  "limits.session_budget": "Session budget used up",
  "limits.permissions_expired": "Expired agent blocked",
  "anomaly.new_tool": "Unusual behaviour blocked",
};

/** Turns a sealed guard event into an alert, or null when it is routine. */
export function alertFromEntry(entry: SealedEntry, dashboardUrl?: string): WitnessAlert | null {
  const sec = entry.security;
  if (!sec) return null;
  const tool = entry.actionMetadata?.toolName;
  let severity: AlertSeverity;
  let title: string;

  switch (entry.operation) {
    case "tool_call_blocked": {
      severity = "critical";
      const containment = sec.findings.map((f) => CONTAINMENT_TITLES[f.rule]).find(Boolean);
      title = containment
        ? `${containment}: ${entry.subjectId} → ${tool ?? "a tool"}`
        : `Blocked: ${entry.subjectId} tried to run ${tool ?? "a tool"}`;
      break;
    }
    case "content_ingested":
      if (entry.outcome !== "flagged") return null;
      severity = "critical";
      title = `Prompt injection detected in content read by ${entry.subjectId}`;
      break;
    case "agent_frozen":
      severity = "critical";
      title = `Agent frozen: ${entry.subjectId}`;
      break;
    case "approval_requested":
      severity = "warning";
      title = `Approval needed: ${entry.subjectId} wants to run ${tool ?? "a tool"}`;
      break;
    case "tool_call_authorized":
      // Watch-only: tell the team what enforcement would have done.
      if (!sec.watchOnly) {
        const risk = entry.outcome === "flagged" ? sec.findings.find((f) => f.rule.startsWith("risk.")) : undefined;
        if (!risk) return null;
        severity = "warning";
        title = `Risky action went ahead: ${entry.subjectId} → ${tool ?? "a tool"}`;
        break;
      }
      severity = "warning";
      title = `Watch-only: would have ${sec.watchOnly.wouldHave === "block" ? "blocked" : "held for approval"} ${entry.subjectId} → ${tool ?? "a tool"}`;
      break;
    case "agent_identity_refused":
      severity = "critical";
      title = `Borrowed agent name refused: ${entry.subjectId}`;
      break;
    case "agent_unfrozen":
      severity = "warning";
      title = `Agent released: ${entry.subjectId}`;
      break;
    default:
      return null;
  }

  return {
    id: entry.seal.hash,
    at: entry.at,
    severity,
    title,
    detail: sec.findings.length ? sec.findings.map((f) => f.description).join("; ") : entry.summary,
    operation: entry.operation,
    agentId: entry.subjectId,
    sessionId: entry.traceId,
    ...(tool ? { tool } : {}),
    tenantId: entry.tenantId,
    ...(entry.systemId ? { systemId: entry.systemId } : {}),
    riskScore: sec.riskScore,
    findings: sec.findings,
    evidence: { seq: entry.seal.seq, hash: entry.seal.hash },
    ...(dashboardUrl ? { dashboardUrl } : {}),
  };
}

async function postJson(url: string, body: unknown, headers: Record<string, string> = {}): Promise<void> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${await res.text().catch(() => "")}`.trim());
}

function tags(f: SecurityFinding): string {
  return [f.owasp && `OWASP ${f.owasp}`, f.atlas && `ATLAS ${f.atlas}`].filter(Boolean).join(" · ");
}

// ─────────────────────────────────────────────────────────────────────────────
// DESTINATIONS
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Slack treats <...> as links and mentions (<!channel>, <https://…|text>).
 * Alert text carries agent-controlled values, so those control characters
 * are escaped as Slack requires.
 */
const slackSafe = (v: string) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** Slack incoming webhook. */
export function slackDestination(webhookUrl: string): AlertDestination {
  return {
    name: "slack",
    send: (raw) => {
      const a: WitnessAlert = { ...raw, title: slackSafe(raw.title), detail: slackSafe(raw.detail), agentId: slackSafe(raw.agentId), tenantId: slackSafe(raw.tenantId) };
      return postJson(webhookUrl, {
      text: `${a.severity === "critical" ? "🚨" : "⚠️"} ${a.title}`,
      blocks: [
        { type: "header", text: { type: "plain_text", text: `${a.severity === "critical" ? "🚨" : "⚠️"} ${a.title}`.slice(0, 150) } },
        { type: "section", text: { type: "mrkdwn", text: a.detail.slice(0, 2900) } },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Agent*\n${a.agentId}` },
            { type: "mrkdwn", text: `*Risk*\n${a.riskScore}/100` },
            { type: "mrkdwn", text: `*Tenant*\n${a.tenantId}` },
            { type: "mrkdwn", text: `*Evidence*\nblock #${a.evidence.seq}` },
          ],
        },
        {
          type: "context",
          elements: [{ type: "mrkdwn", text: [a.findings.map(tags).filter(Boolean)[0], `hash ${a.evidence.hash.slice(0, 16)}…`, a.dashboardUrl && `<${a.dashboardUrl}|Open dashboard>`].filter(Boolean).join(" · ") }],
        },
      ],
      });
    },
  };
}

/** Microsoft Teams Workflows webhook ("When a Teams webhook request is received"). */
export function teamsDestination(webhookUrl: string): AlertDestination {
  return {
    name: "teams",
    send: (a) => postJson(webhookUrl, {
      type: "message",
      attachments: [{
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body: [
            { type: "TextBlock", size: "Medium", weight: "Bolder", color: a.severity === "critical" ? "Attention" : "Warning", text: a.title, wrap: true },
            { type: "TextBlock", text: a.detail, wrap: true },
            {
              type: "FactSet",
              facts: [
                { title: "Agent", value: a.agentId },
                { title: "Risk", value: `${a.riskScore}/100` },
                { title: "Tenant", value: a.tenantId },
                { title: "Evidence", value: `block #${a.evidence.seq} · ${a.evidence.hash.slice(0, 16)}…` },
              ],
            },
          ],
          ...(a.dashboardUrl ? { actions: [{ type: "Action.OpenUrl", title: "Open dashboard", url: a.dashboardUrl }] } : {}),
        },
      }],
    }),
  };
}

/** Splunk HTTP Event Collector, e.g. https://splunk.example:8088/services/collector/event */
export function splunkHecDestination(url: string, token: string, options: { index?: string; sourcetype?: string } = {}): AlertDestination {
  return {
    name: "splunk",
    send: (a) => postJson(url, {
      time: Date.parse(a.at) / 1000,
      host: os.hostname(),
      source: "pegbit-witness",
      sourcetype: options.sourcetype ?? "pegbit:witness:alert",
      ...(options.index ? { index: options.index } : {}),
      event: a,
    }, { Authorization: `Splunk ${token}` }),
  };
}

/** Any JSON webhook: Sentinel via a Logic App, Datadog, PagerDuty bridges, internal SOAR. */
export function webhookDestination(url: string, headers: Record<string, string> = {}): AlertDestination {
  return { name: "webhook", send: (a) => postJson(url, a, headers) };
}

// Line breaks would let agent-controlled text forge extra syslog lines.
const cefHeader = (v: string) => v.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
const cefExt = (v: string) => v.replace(/\\/g, "\\\\").replace(/=/g, "\\=").replace(/\r?\n/g, " ");

/** Formats an alert as ArcSight Common Event Format (CEF). */
export function toCef(a: WitnessAlert): string {
  const severity = a.severity === "critical" ? 9 : 5;
  const ext: [string, string][] = [
    ["rt", String(Date.parse(a.at))],
    ["suser", a.agentId],
    ["act", a.operation],
    ["cs1Label", "tool"], ["cs1", a.tool ?? ""],
    ["cs2Label", "tenant"], ["cs2", a.tenantId],
    ["cs3Label", "session"], ["cs3", a.sessionId],
    ["cs4Label", "evidenceHash"], ["cs4", a.evidence.hash],
    ["cn1Label", "evidenceSeq"], ["cn1", String(a.evidence.seq)],
    ["cn2Label", "riskScore"], ["cn2", String(a.riskScore)],
    ["msg", a.detail.slice(0, 1000)],
  ];
  return `CEF:0|PegBit|Witness|1.0|${cefHeader(a.operation)}|${cefHeader(a.title)}|${severity}|${ext.map(([k, v]) => `${k}=${cefExt(v)}`).join(" ")}`;
}

/** CEF over syslog (RFC 5424), for Microsoft Sentinel, QRadar, ArcSight and similar. */
export function syslogCefDestination(host: string, port = 514, protocol: "udp" | "tcp" = "udp"): AlertDestination {
  return {
    name: "syslog-cef",
    send: (a) => {
      // facility 10 (security/auth), severity 2 (critical) or 4 (warning)
      const pri = 10 * 8 + (a.severity === "critical" ? 2 : 4);
      const line = `<${pri}>1 ${new Date(a.at).toISOString()} ${os.hostname()} pegbit-witness - - - ${toCef(a)}`;
      return new Promise<void>((resolve, reject) => {
        if (protocol === "udp") {
          const sock = dgram.createSocket(host.includes(":") ? "udp6" : "udp4");
          sock.send(Buffer.from(line), port, host, (err) => { sock.close(); err ? reject(err) : resolve(); });
        } else {
          const sock = net.createConnection({ host, port }, () => sock.end(`${line}\n`));
          sock.setTimeout(10_000, () => sock.destroy(new Error("syslog TCP timeout")));
          sock.on("close", (hadError) => (hadError ? undefined : resolve()));
          sock.on("error", reject);
        }
      });
    },
  };
}

/** Appends alerts as JSON lines, for a log forwarder (Splunk UF, Azure Monitor Agent, Fluent Bit). */
export function jsonFileDestination(filePath: string): AlertDestination {
  return {
    name: "file",
    send: async (a) => {
      await fsp.mkdir(path.dirname(filePath), { recursive: true });
      await fsp.appendFile(filePath, JSON.stringify(a) + "\n", "utf-8");
    },
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// CONFIGURATION & DISPATCH
// ─────────────────────────────────────────────────────────────────────────────

/** Sends an alert by email, through the mail settings Witness already has (WITNESS_SMTP_URL). */
export function emailDestination(to: readonly string[], send: (msg: { to: string; subject: string; text: string }) => Promise<void>): AlertDestination {
  return {
    name: `email (${to.length} address${to.length === 1 ? "" : "es"})`,
    send: async (a) => {
      const text = [a.title, "", a.detail, "", `Organisation: ${a.tenantId}`, a.agentId !== "witness" ? `Agent: ${a.agentId}` : "", `Where it is recorded: block #${a.evidence.seq}`, a.dashboardUrl ? `Console: ${a.dashboardUrl}` : ""].filter((l, i, all) => l !== "" || all[i - 1] !== "").join("\n");
      const subject = `${a.severity === "critical" ? "[Witness: urgent]" : "[Witness]"} ${a.title}`.replace(/[\r\n]+/g, " ").slice(0, 160);
      const results = await Promise.allSettled(to.map((address) => send({ to: address, subject, text })));
      const failed = results.filter((r) => r.status === "rejected");
      if (failed.length === to.length) throw new Error((failed[0] as PromiseRejectedResult).reason instanceof Error ? ((failed[0] as PromiseRejectedResult).reason as Error).message : "no email could be sent");
    },
  };
}

export type AlertDestinationConfig =
  | { type: "email"; to: readonly string[] }
  | { type: "slack"; url: string }
  | { type: "teams"; url: string }
  | { type: "splunk"; url: string; token: string; index?: string; sourcetype?: string }
  | { type: "webhook"; url: string; headers?: Record<string, string> }
  | { type: "syslog"; host: string; port?: number; protocol?: "udp" | "tcp" }
  | { type: "file"; path: string };

export function destinationFromConfig(c: AlertDestinationConfig, mail?: (msg: { to: string; subject: string; text: string }) => Promise<void>): AlertDestination {
  switch (c.type) {
    case "email":
      if (!mail) throw new Error("Email alerts need email sending: set WITNESS_SMTP_URL and WITNESS_MAIL_FROM");
      return emailDestination(c.to, mail);
    case "slack": return slackDestination(c.url);
    case "teams": return teamsDestination(c.url);
    case "splunk": return splunkHecDestination(c.url, c.token, c);
    case "webhook": return webhookDestination(c.url, c.headers);
    case "syslog": return syslogCefDestination(c.host, c.port, c.protocol);
    case "file": return jsonFileDestination(c.path);
  }
}

/** Reads destinations from environment variables. Secrets stay out of config files. */
export function destinationsFromEnv(env: NodeJS.ProcessEnv = process.env): AlertDestinationConfig[] {
  const out: AlertDestinationConfig[] = [];
  if (env.WITNESS_SLACK_WEBHOOK) out.push({ type: "slack", url: env.WITNESS_SLACK_WEBHOOK });
  if (env.WITNESS_TEAMS_WEBHOOK) out.push({ type: "teams", url: env.WITNESS_TEAMS_WEBHOOK });
  if (env.WITNESS_SPLUNK_HEC_URL && env.WITNESS_SPLUNK_HEC_TOKEN) {
    out.push({ type: "splunk", url: env.WITNESS_SPLUNK_HEC_URL, token: env.WITNESS_SPLUNK_HEC_TOKEN, ...(env.WITNESS_SPLUNK_INDEX ? { index: env.WITNESS_SPLUNK_INDEX } : {}) });
  }
  if (env.WITNESS_ALERT_WEBHOOK) {
    out.push({ type: "webhook", url: env.WITNESS_ALERT_WEBHOOK, ...(env.WITNESS_ALERT_WEBHOOK_AUTH ? { headers: { Authorization: env.WITNESS_ALERT_WEBHOOK_AUTH } } : {}) });
  }
  if (env.WITNESS_SYSLOG) {
    const [host, port, protocol] = env.WITNESS_SYSLOG.split(":");
    out.push({ type: "syslog", host: host!, port: port ? Number(port) : 514, protocol: protocol === "tcp" ? "tcp" : "udp" });
  }
  if (env.WITNESS_ALERT_EMAIL) {
    const to = env.WITNESS_ALERT_EMAIL.split(",").map((a) => a.trim()).filter(Boolean);
    if (to.length) out.push({ type: "email", to });
  }
  if (env.WITNESS_ALERT_FILE) out.push({ type: "file", path: env.WITNESS_ALERT_FILE });
  return out;
}

export interface DeliveryResult {
  readonly destination: string;
  readonly ok: boolean;
  readonly error?: string;
}

export class AlertDispatcher {
  private readonly destinations: readonly AlertDestination[];
  private readonly minSeverity: AlertSeverity;
  private readonly dashboardUrl?: string;
  private readonly log: (line: string) => void;

  constructor(options: { destinations: readonly AlertDestination[]; minSeverity?: AlertSeverity; dashboardUrl?: string; log?: (line: string) => void }) {
    this.destinations = options.destinations;
    this.minSeverity = options.minSeverity ?? "warning";
    this.dashboardUrl = options.dashboardUrl;
    this.log = options.log ?? ((l) => console.warn(l));
  }

  get size(): number {
    return this.destinations.length;
  }

  names(): string[] {
    return this.destinations.map((d) => d.name);
  }

  /** Alert on a sealed entry if it is a security event. Never throws. */
  async dispatchEntry(entry: SealedEntry): Promise<DeliveryResult[]> {
    const alert = alertFromEntry(entry, this.dashboardUrl);
    if (!alert || (this.minSeverity === "critical" && alert.severity !== "critical")) return [];
    return this.send(alert);
  }

  /** Deliver to every destination, retrying twice with back-off. Never throws. */
  async send(alert: WitnessAlert): Promise<DeliveryResult[]> {
    return Promise.all(this.destinations.map(async (d) => {
      let lastError = "";
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          await d.send(alert);
          return { destination: d.name, ok: true };
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err);
          if (attempt < 2) await new Promise((r) => setTimeout(r, 250 * 2 ** attempt));
        }
      }
      this.log(`[Alerts] ${d.name} delivery failed for block #${alert.evidence.seq}: ${lastError}`);
      return { destination: d.name, ok: false, error: lastError };
    }));
  }
}
