/**
 * PegBit Witness — Workspace
 *
 * One governed AI system (or one organisation): its own evidence chain, policy,
 * guard, approvals, timestamp anchors, alerts and optional model gateway. A
 * Witness server hosts one or many workspaces; nothing is shared between them
 * except the server process.
 *
 * Policy is editable at run time. Every change is validated, kept as a new
 * version in policy-history.jsonl (itself hash-chained), sealed into the
 * evidence chain with who made it and why, and applied to the guard at once.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import readline from "node:readline";
import nodeCrypto from "node:crypto";
import { approvedCommandProblem } from "./commands.ts";
import { canonical, record, sha256 } from "./audit.ts";
import { AlertDispatcher, destinationFromConfig, type AlertDestinationConfig, type WitnessAlert } from "./alerts.ts";
import { OperationalMonitor, parseSilenceRules } from "./monitor.ts";
import { anchorBatch, HttpRFC3161Client, LocalMockTSA, verifyAnchorReceipt, type AnchorReceipt, type TimestampAuthorityClient } from "./anchor.ts";
import type { SealedEntry } from "./contract.ts";
import { IndexedEvidenceStore } from "./evidence-store.ts";
import { DEFAULT_PROTECTED_RESOURCES, WitnessGuard, type AgentPolicy, type ApprovalRequest, type Capability, type GuardMode, type GuardOptions, type ProtectedResource, type Protection, type SequenceRule, type ToolPolicy } from "./guard.ts";
import { WitnessProxy } from "./proxy.ts";
import { verifyStreamingEvidenceFile } from "./verifier.ts";
import { applySuggestions, buildWatchReview, type FeedbackLabel, type WatchReview } from "./watch-review.ts";
import { personalFingerprint } from "./personal-data.ts";
import { receiptKey, type ReceiptCopyTarget } from "./receipt-copies.ts";
import { ModelLimiter, validateModelLimits, type ModelLimits } from "./model-limits.ts";

export interface WitnessPolicyFile {
  readonly tenantId: string;
  readonly systemId?: string;
  readonly tools: Record<string, ToolPolicy>;
  readonly agents: Record<string, AgentPolicy>;
  readonly decoys?: string[];
  readonly untrustedSensitiveAction?: "review" | "block";
  /** Extra resources no agent may change, added to the built-in list. */
  readonly protectedResources?: ProtectedResource[];
  readonly escalation?: { maxViolations: number; windowSec: number };
  readonly baseline?: { warmup: number; action: "review" | "flag" };
  /** Policy for tools not listed in `tools` (otherwise they are blocked). */
  readonly defaultTool?: ToolPolicy;
  /** "watch" records what would be blocked without stopping agents. Default "enforce". */
  readonly mode?: GuardMode;
  /** "strong" asks a person before risky actions and does not take an agent's word for what it read. Default "standard": marks them and alerts. */
  readonly protection?: Protection;
  /** Folders, files, tables or URLs that hold personal data. */
  readonly personalDataLocations?: string[];
  /** How Witness is known where it runs (container, service and host names), and AI provider addresses agents must not call directly. */
  readonly oversight?: { names?: string[]; modelHosts?: string[] };
  /** Patterns across several actions; the built-in ones apply when this is left out, [] turns them off. */
  readonly sequences?: SequenceRule[];
  /** How often each AI feature (the x-system-id an app sends) may call the model. Calls only, not tokens or cost. "*" covers features not listed. */
  readonly modelLimits?: ModelLimits;
}

/**
 * What a key may do in its workspace:
 *  - agent: the tool and model gateways only. Cannot read evidence, approve, unfreeze or change policy.
 *  - auditor: read everything, change nothing.
 *  - approver: auditor, plus approve or deny held actions and freeze agents.
 *  - operator: everything in the workspace, including policy, unfreezing and imports.
 */
export type KeyRole = "agent" | "auditor" | "approver" | "operator";

export interface WorkspaceKey {
  readonly role: KeyRole;
  readonly key: string;
  /** Person or system holding the key. Recorded as the actor for approvals, freezes and policy changes. */
  readonly name?: string;
  /**
   * Agent keys only: the agents this key may act as. "ops-*" allows a family.
   * Any other name is refused and recorded against this key. Without it, the
   * key may use any agent's name, so a frozen agent could borrow another's.
   */
  readonly agents?: readonly string[];
}

/** "name[agent-one|ops-*]" from WITNESS_AGENT_KEYS: a key's name, and the agents it may act as. */
export function parseAgentKeyName(text: string): { name: string; agents?: string[] } {
  if (!/[[\]]/.test(text)) return { name: text };
  const m = /^([^[\]]+)\[([^[\]]+)\]$/.exec(text);
  const agents = m?.[2]!.split("|").map((a) => a.trim()).filter(Boolean) ?? [];
  if (!m || !agents.length) throw new Error(`Agent key "${text}": write it as name[agent-one|agent-two]:key`);
  return { name: m[1]!.trim(), agents };
}

export interface WorkspaceConfig {
  /** URL-safe identifier, e.g. "meridian-compliance". */
  readonly id: string;
  readonly name?: string;
  readonly dataDir: string;
  readonly policy: WitnessPolicyFile;
  /**
   * Key that grants everything in this workspace, gateway included. Kept for
   * simple set-ups; prefer `keys`, so agents never hold a key that can approve
   * their own actions. The server's admin key grants all workspaces.
   */
  readonly apiKey?: string;
  /** Keys with a single role each. */
  readonly keys?: readonly WorkspaceKey[];
  /** Model gateway for this workspace. */
  /** upstreamKey: the provider key, held by Witness so agents never have it (see WitnessProxyOptions). */
  readonly proxy?: { readonly port: number; readonly upstream: string; readonly upstreamKey?: string; /** "anthropic" or "openai", when the address does not make it obvious. Used to check the key. */ readonly provider?: string };
  readonly alerts?: readonly AlertDestinationConfig[];
  /** Alert after this many provider errors for the same provider/model/class within the window. Defaults to 5 in 5 minutes, with a 15 minute cooldown. Set false to disable. */
  readonly providerErrorAlerts?: false | { readonly threshold?: number; readonly windowSec?: number; readonly cooldownSec?: number };
  /** Tell people when records stop arriving: "60@23-6,360" is 60 minutes between 23:00 and 06:00 UTC, 360 the rest of the day. */
  readonly silenceAlert?: string;
  /** Load `policy` as a new version even when edited versions exist. Default false: edits survive restarts. */
  readonly forcePolicyFromConfig?: boolean;
}

export interface WorkspaceRuntime {
  readonly anchorIntervalSec: number;
  readonly approvalTimeoutSec: number;
  readonly offlineTsa: boolean;
  readonly tsaUrl?: string;
  readonly dashboardUrl?: string;
  readonly host: string;
  /** Gateway key when the workspace has none of its own. */
  readonly fallbackGatewayKey?: string;
  readonly secondOpinion?: GuardOptions["secondOpinion"];
  /** Off-server, write-once copies of every timestamp receipt (see receipt-copies.ts). */
  readonly receiptCopies?: readonly ReceiptCopyTarget[];
  /** Sends email, for email alerts. */
  readonly mail?: (msg: { to: string; subject: string; text: string }) => Promise<void>;
  /** Silence limit for every workspace that does not set its own. */
  readonly silenceAlert?: string;
  readonly monitorCheckEverySec?: number;
  /** For tests: how the provider key is checked. */
  readonly providerFetch?: typeof fetch;
  readonly log: (line: string) => void;
}

export interface AnchorRecord {
  readonly receipt: AnchorReceipt;
  /** Hash of the previous AnchorRecord line, or "genesis". */
  readonly prevRecordHash: string;
  readonly recordHash: string;
  /** False when the receipt came from the local mock TSA. */
  readonly publicTsa: boolean;
}

/** A sensitive action waiting for a person's decision. */
export interface PendingApproval {
  readonly id: string;
  readonly agentId: string;
  readonly sessionId: string;
  readonly tool: string;
  readonly args: unknown;
  readonly riskScore: number;
  readonly reasons: readonly string[];
  readonly requestedAt: string;
  readonly expiresAt: string;
  /** 1, or 2 for two-person approval. */
  readonly needed: number;
  /** Who has approved so far (two-person approvals wait for a second, different person). */
  readonly approvedBy: readonly string[];
}

export interface PolicyVersion {
  readonly version: number;
  readonly at: string;
  readonly actor: string;
  readonly reason: string;
  readonly policyHash: string;
  readonly prevRecordHash: string;
  readonly recordHash: string;
  readonly policy: WitnessPolicyFile;
}

const CAPABILITIES: readonly Capability[] = ["read", "write", "delete", "read_secrets", "external_send", "execute", "permission_change", "payment", "spawn"];

/** Returns problems with a policy, or an empty list when it is valid. */
export function validatePolicy(p: unknown): string[] {
  const errors: string[] = [];
  const o = p as Partial<WitnessPolicyFile> | null;
  if (!o || typeof o !== "object") return ["Policy must be an object"];
  if (typeof o.tenantId !== "string" || !o.tenantId) errors.push("tenantId is required");
  if (!o.tools || typeof o.tools !== "object") errors.push("tools must be an object");
  if (!o.agents || typeof o.agents !== "object") errors.push("agents must be an object");
  if (o.protection !== undefined && o.protection !== "standard" && o.protection !== "strong") errors.push('protection must be "standard" or "strong"');
  const checkTool = (name: string, t: ToolPolicy | undefined) => {
    if (!t || !Array.isArray(t.capabilities)) { errors.push(`Tool ${name}: capabilities must be a list`); return; }
    for (const c of t.capabilities) if (!CAPABILITIES.includes(c)) errors.push(`Tool ${name}: unknown capability "${c}"`);
    for (const k of ["pathArg", "destinationArg", "commandArg", "subjectArg"] as const) if (t[k] !== undefined && typeof t[k] !== "string") errors.push(`Tool ${name}: ${k} must be text`);
    if (t.personalData !== undefined && typeof t.personalData !== "boolean") errors.push(`Tool ${name}: personalData must be true or false`);
  };
  for (const [name, t] of Object.entries(o.tools ?? {})) checkTool(name, t);
  if (o.defaultTool) checkTool("(default)", o.defaultTool);
  for (const [name, a] of Object.entries(o.agents ?? {})) {
    if (!/^[\w.@-]{1,80}$/.test(name)) errors.push(`Agent name "${name}" may use letters, numbers, . _ - @ only`);
    if (!a || !Array.isArray(a.allowedTools)) { errors.push(`Agent ${name}: allowedTools must be a list`); continue; }
    if (a.allowedCommands !== undefined) {
      if (!Array.isArray(a.allowedCommands)) errors.push(`Agent ${name}: allowedCommands must be a list`);
      else for (const c of a.allowedCommands) { const bad = approvedCommandProblem(c); if (bad) errors.push(`Agent ${name}: allowedCommands entry ${JSON.stringify(c)} ${bad}`); }
    }
    if (a.allowedDestinations && !Array.isArray(a.allowedDestinations)) errors.push(`Agent ${name}: allowedDestinations must be a list`);
    for (const k of ["maxActionsPerMinute", "maxActionsPerSession"] as const) {
      if (a[k] !== undefined && (!Number.isInteger(a[k]) || a[k]! < 1)) errors.push(`Agent ${name}: ${k} must be a whole number above 0`);
    }
    if (a.validUntil !== undefined && Number.isNaN(Date.parse(a.validUntil))) errors.push(`Agent ${name}: validUntil must be a date`);
    const pd = a.personalData;
    if (pd !== undefined) {
      if (!pd || typeof pd.purpose !== "string" || !pd.purpose.trim()) errors.push(`Agent ${name}: personalData needs a purpose saying what the agent uses personal data for`);
      else if (pd.maxRecordsPerSession !== undefined && (!Number.isInteger(pd.maxRecordsPerSession) || pd.maxRecordsPerSession < 1)) errors.push(`Agent ${name}: personalData.maxRecordsPerSession must be a whole number above 0`);
    }
  }
  for (const [name, a] of Object.entries(o.agents ?? {})) {
    if (a?.maxOutboundPerDay !== undefined && (!Number.isInteger(a.maxOutboundPerDay) || a.maxOutboundPerDay < 1)) errors.push(`Agent ${name}: maxOutboundPerDay must be a whole number above 0`);
    if (a?.personalData?.maxRecordsPerDay !== undefined && (!Number.isInteger(a.personalData.maxRecordsPerDay) || a.personalData.maxRecordsPerDay < 1)) errors.push(`Agent ${name}: personalData.maxRecordsPerDay must be a whole number above 0`);
    if (a?.twoPersonApproval !== undefined && (!Array.isArray(a.twoPersonApproval) || a.twoPersonApproval.some((t) => typeof t !== "string" || !t))) errors.push(`Agent ${name}: twoPersonApproval must be a list of tool names or "capability:<name>"`);
  }
  for (const r of o.sequences ?? []) {
    if (!r?.name || !/^[a-z0-9_]{1,40}$/.test(r.name) || !Array.isArray(r.steps) || r.steps.length < 2 || !["review", "block"].includes(r.action) || !r.description) errors.push(`Sequence ${JSON.stringify(r?.name ?? r)} needs a name (a-z, 0-9, _), a description, at least two steps and action review or block`);
  }
  if (o.oversight !== undefined && (typeof o.oversight !== "object" || [o.oversight.names, o.oversight.modelHosts].some((l) => l !== undefined && (!Array.isArray(l) || l.some((x) => typeof x !== "string" || !x.trim()))))) errors.push("oversight.names and oversight.modelHosts must be lists of names");
  if (o.personalDataLocations !== undefined && (!Array.isArray(o.personalDataLocations) || o.personalDataLocations.some((l) => typeof l !== "string" || !l.trim()))) errors.push("personalDataLocations must be a list of paths or names");
  errors.push(...validateModelLimits(o.modelLimits));
  if (o.untrustedSensitiveAction && !["review", "block"].includes(o.untrustedSensitiveAction)) errors.push("untrustedSensitiveAction must be review or block");
  if (o.mode !== undefined && !["enforce", "watch"].includes(o.mode)) errors.push("mode must be enforce or watch");
  for (const [name, a] of Object.entries(o.agents ?? {})) {
    if (a?.mode !== undefined && !["enforce", "watch"].includes(a.mode)) errors.push(`Agent ${name}: mode must be enforce or watch`);
  }
  for (const r of o.protectedResources ?? []) {
    if (!r?.pattern || !["witness", "agent_config", "system", "important"].includes(r.kind)) errors.push(`Protected resource ${JSON.stringify(r)} needs a pattern and kind witness, agent_config, system or important`);
  }
  return errors;
}

export class Workspace {
  readonly id: string;
  readonly name: string;
  readonly dataDir: string;
  readonly evidencePath: string;
  readonly anchorsPath: string;
  readonly historyPath: string;
  readonly store: IndexedEvidenceStore;
  readonly guard: WitnessGuard;
  readonly alerts: AlertDispatcher;
  readonly apiKey?: string;
  readonly keys: readonly WorkspaceKey[];
  readonly proxyConfig?: { readonly port: number; readonly upstream: string };
  private policyNow: WitnessPolicyFile;
  private readonly limiter = new ModelLimiter();
  private policyVersionNow = 0;
  private policyFileDiffersNow = false;
  private readonly config: WorkspaceConfig;
  private readonly rt: WorkspaceRuntime;
  private readonly clients = new Set<http.ServerResponse>();
  private readonly emitted = new Set<string>();
  private readonly approvals = new Map<string, { approval: PendingApproval; settle: (answer: { approved: boolean; approverId: string }) => void }>();
  private readonly importedHashes = new Set<string>();
  private proxy: WitnessProxy | null = null;
  private readonly monitor: OperationalMonitor;
  private tipNow = { seq: -1, hash: "genesis" };
  private proxyPortNow?: number;
  private anchorTimer: NodeJS.Timeout | null = null;
  private anchoring = false;
  private readonly lastSeen = new Map<string, string>();
  /** Per off-server target: receipts confirmed copied (by record hash), and the last failure. */
  private readonly copyState = new Map<string, { copied: Set<string>; lastError: string | null; lastAt: string | null }>();
  private readonly providerFailureTimes = new Map<string, number[]>();
  private readonly providerFailureAlertedAt = new Map<string, number>();

  constructor(config: WorkspaceConfig, runtime: WorkspaceRuntime) {
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(config.id)) throw new Error(`Workspace id "${config.id}" may use letters, numbers, _ and - only`);
    const errors = validatePolicy(config.policy);
    if (errors.length) throw new Error(`Policy for workspace ${config.id} is invalid: ${errors.join("; ")}`);
    const providerErrorAlerts = config.providerErrorAlerts;
    if (providerErrorAlerts && [providerErrorAlerts.threshold, providerErrorAlerts.windowSec, providerErrorAlerts.cooldownSec].some((n) => n !== undefined && (!Number.isInteger(n) || n < 1))) {
      throw new Error(`Workspace ${config.id}: providerErrorAlerts threshold, windowSec and cooldownSec must be whole numbers above 0`);
    }
    this.config = config;
    this.rt = runtime;
    this.id = config.id;
    this.name = config.name ?? config.id;
    this.dataDir = path.resolve(config.dataDir);
    this.apiKey = config.apiKey;
    this.keys = config.keys ?? [];
    for (const k of this.keys) {
      if (!["agent", "auditor", "approver", "operator"].includes(k.role)) throw new Error(`Workspace ${config.id}: key role must be agent, auditor, approver or operator`);
      if (!k.key || k.key.length < 16) throw new Error(`Workspace ${config.id}: each key must be at least 16 characters`);
      if (k.agents !== undefined) {
        if (k.role !== "agent") throw new Error(`Workspace ${config.id}: only agent keys can list agents`);
        if (!Array.isArray(k.agents) || !k.agents.length || k.agents.some((a) => typeof a !== "string" || !a.trim())) throw new Error(`Workspace ${config.id}: agents on a key must be a list of one or more agent names`);
      }
    }
    this.proxyConfig = config.proxy;
    fs.mkdirSync(this.dataDir, { recursive: true });
    this.evidencePath = path.join(this.dataDir, "evidence.jsonl");
    this.anchorsPath = path.join(this.dataDir, "anchors.jsonl");
    this.historyPath = path.join(this.dataDir, "policy-history.jsonl");
    this.store = new IndexedEvidenceStore(this.evidencePath);
    this.policyNow = config.policy;
    this.alerts = new AlertDispatcher({ destinations: (config.alerts ?? []).map((c) => destinationFromConfig(c, runtime.mail)), dashboardUrl: runtime.dashboardUrl, log: runtime.log });
    let silenceRules;
    try { const text = config.silenceAlert ?? runtime.silenceAlert; silenceRules = text ? parseSilenceRules(text) : undefined; }
    catch (err) { throw new Error(`Workspace ${config.id}: silence alert: ${(err as Error).message}`); }
    this.monitor = new OperationalMonitor({
      workspaceId: config.id, alerts: this.alerts, log: runtime.log, tenantId: () => this.policyNow.tenantId, systemId: () => this.policyNow.systemId,
      tip: () => this.tipNow, ...(runtime.dashboardUrl ? { dashboardUrl: runtime.dashboardUrl } : {}),
      ...(silenceRules ? { silenceRules } : {}), ...(runtime.monitorCheckEverySec ? { checkEverySec: runtime.monitorCheckEverySec } : {}),
      ...(config.proxy?.upstreamKey ? { provider: { upstream: config.proxy.upstream, key: config.proxy.upstreamKey, ...(config.proxy.provider ? { kind: config.proxy.provider } : {}), ...(runtime.providerFetch ? { fetch: runtime.providerFetch } : {}) } } : {}),
    });
    this.guard = new WitnessGuard({
      sink: this.store,
      tenantId: config.policy.tenantId,
      systemId: config.policy.systemId,
      ...this.guardPolicy(config.policy),
      ...(runtime.secondOpinion ? { secondOpinion: runtime.secondOpinion } : {}),
      approver: (request) => this.requestApproval(request),
      onEvent: (e) => this.onSealed(e),
    });
  }

  get policy(): WitnessPolicyFile { return this.policyNow; }
  get policyVersion(): number { return this.policyVersionNow; }
  /** True when the policy file given at start-up differs from the active policy, so the file is being ignored. */
  get policyFileIgnored(): boolean { return this.policyFileDiffersNow; }
  get proxyPort(): number | undefined { return this.proxyPortNow; }
  /** Silence and provider-key health, for the status page. */
  monitorStatus() { return { silence: this.monitor.silenceStatus(), providerKey: this.monitor.providerKeyStatus() }; }
  /** One look at the silence clock (tests). */
  checkSilenceNow(): void { this.monitor.check(); }

  /** Load evidence, restore containment state, resume the policy, start the gateway and anchoring. */
  async start(): Promise<void> {
    // One streaming pass: a restart must not lift a freeze or forget what normal looks like.
    await this.store.init((e) => {
      this.tipNow = { seq: e.seal.seq, hash: e.seal.hash };
      this.monitor.seed(e);
      this.trackProviderFailure(e, false);
      this.guard.restoreEntry(e);
      if (e.security) this.lastSeen.set(e.subjectId, e.at);
      if (e.operation === "vendor_event" && e.payloadProof?.inputHash) this.importedHashes.add(e.payloadProof.inputHash);
      // Calls from the last 24 hours count toward the limits after a restart.
      if (e.operation === "model_request") { const at = Date.parse(e.at); if (Date.now() - at < 86_400_000) this.limiter.record(e.systemId ?? "", at); }
    });
    await this.resumePolicy();

    if (this.config.proxy) {
      // Agents connect with agent keys (or the all-in-one workspace key).
      const own = [...this.keys.filter((k) => k.role === "agent"), ...(this.config.apiKey ? [this.config.apiKey] : [])];
      const gatewayKeys = own.length ? own : this.rt.fallbackGatewayKey ? [this.rt.fallbackGatewayKey] : [];
      this.proxy = new WitnessProxy({
        sink: this.store,
        upstreamBaseUrl: this.config.proxy.upstream,
        guard: this.guard,
        failMode: "closed",
        ...(gatewayKeys.length ? { gatewayKeys } : {}),
        ...(this.config.proxy.upstreamKey ? { upstreamKey: this.config.proxy.upstreamKey } : {}),
        defaultTenantId: this.policyNow.tenantId,
        defaultSystemId: this.policyNow.systemId,
        onSealed: (e) => this.onSealed(e),
        onUpstreamKeyRejected: (status) => this.monitor.providerKeyRejected(status),
        modelLimits: () => this.policyNow.modelLimits,
        limitMode: () => this.policyNow.mode ?? "enforce",
        limiter: this.limiter,
      });
      this.proxyPortNow = (await this.proxy.listen(this.config.proxy.port, this.rt.host)).port;
    }

    this.monitor.start();

    if (this.rt.anchorIntervalSec > 0) {
      this.anchorTimer = setInterval(() => void this.anchorNow().catch((e) => this.rt.log(`[${this.id}] [Anchor] ${e.message}`)), this.rt.anchorIntervalSec * 1000);
      this.anchorTimer.unref();
    }
  }

  async stop(): Promise<void> {
    if (this.anchorTimer) clearInterval(this.anchorTimer);
    this.monitor.stop();
    for (const c of this.clients) c.end();
    this.clients.clear();
    await this.proxy?.close();
  }

  // ── Policy ────────────────────────────────────────────────────────────────

  private guardPolicy(p: WitnessPolicyFile) {
    return {
      mode: p.mode ?? "enforce",
      protection: p.protection,
      tools: p.tools,
      agents: p.agents,
      decoys: p.decoys,
      untrustedSensitiveAction: p.untrustedSensitiveAction,
      defaultTool: p.defaultTool,
      protectedResources: this.protectedResources(p),
      escalation: p.escalation,
      baseline: p.baseline,
      personalDataLocations: p.personalDataLocations,
      oversight: p.oversight,
      sequences: p.sequences,
    };
  }

  /** Built-in protected resources, this workspace's data folder, and the policy's additions. */
  protectedResources(p: WitnessPolicyFile = this.policyNow): ProtectedResource[] {
    return [
      ...DEFAULT_PROTECTED_RESOURCES,
      { pattern: this.dataDir.replace(/\\/g, "/"), kind: "witness" },
      ...(p.protectedResources ?? []),
    ];
  }

  async policyHistory(): Promise<PolicyVersion[]> {
    if (!fs.existsSync(this.historyPath)) return [];
    const raw = await fsp.readFile(this.historyPath, "utf-8");
    return raw.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as PolicyVersion);
  }

  private async resumePolicy(): Promise<void> {
    const history = await this.policyHistory();
    const latest = history[history.length - 1];
    if (latest && !this.config.forcePolicyFromConfig) {
      this.policyNow = latest.policy;
      this.policyVersionNow = latest.version;
      this.guard.updatePolicy(this.guardPolicy(latest.policy));
      // Once a workspace has a policy history, the policy file is not read again. Say so when they differ,
      // so nobody edits the file and wonders why nothing changed.
      if (latest.policyHash !== (await sha256(canonical(this.config.policy)))) {
        this.policyFileDiffersNow = true;
        console.warn(
          `[Witness] Workspace "${this.config.id}": the policy file differs from the active policy (version ${latest.version}, set by ${latest.actor} on ${latest.at.slice(0, 10)}). ` +
          `The file is NOT used after the first start. To change the policy, use PUT /api/policy (or the console). To load the file anyway, set forcePolicyFromConfig for this workspace.`,
        );
      }
      return;
    }
    const sameAsLatest = latest && latest.policyHash === (await sha256(canonical(this.config.policy)));
    if (sameAsLatest) {
      this.policyVersionNow = latest!.version;
      return;
    }
    await this.writePolicyVersion(this.config.policy, "configuration file", latest ? "Loaded from the configuration file at start-up" : "Initial policy");
  }

  /**
   * Replace the policy. Validated first; the tenant cannot change. The new
   * version is kept, sealed into the evidence chain and applied at once.
   */
  async updatePolicy(next: WitnessPolicyFile, actor: string, reason: string): Promise<{ version: number; evidence: { seq: number; hash: string } }> {
    const errors = validatePolicy(next);
    if (next.tenantId !== this.policyNow.tenantId) errors.push(`tenantId cannot change (it is ${this.policyNow.tenantId})`);
    if (!actor.trim()) errors.push("Who is making the change is required");
    if (!reason.trim()) errors.push("A reason for the change is required");
    if (errors.length) throw Object.assign(new Error(errors.join("; ")), { status: 400 });
    // Decoys are never sent to the console, so an edit without them keeps the current ones.
    const merged: WitnessPolicyFile = { ...next, decoys: next.decoys ?? this.policyNow.decoys };
    return this.writePolicyVersion(merged, actor.trim(), reason.trim());
  }

  private async writePolicyVersion(policy: WitnessPolicyFile, actor: string, reason: string) {
    const history = await this.policyHistory();
    const prev = history[history.length - 1];
    const version = (prev?.version ?? 0) + 1;
    const policyHash = await sha256(canonical(policy));
    const at = new Date().toISOString();
    const prevRecordHash = prev?.recordHash ?? "genesis";
    const recordHash = await sha256(canonical({ version, at, actor, reason, policyHash, prevRecordHash }));
    const entry: PolicyVersion = { version, at, actor, reason, policyHash, prevRecordHash, recordHash, policy };
    await fsp.appendFile(this.historyPath, JSON.stringify(entry) + "\n", "utf-8");

    const before = prev?.policy;
    const sealed = await record(this.store, {
      traceId: `policy_v${version}`,
      at,
      subjectId: actor,
      tenantId: policy.tenantId,
      ...(policy.systemId ? { systemId: policy.systemId } : {}),
      operation: "policy_changed",
      summary: `Policy v${version} by ${actor}: ${reason}${before ? ` (${describeChange(before, policy)})` : ""}`,
      outcome: "ok",
      provider: "witness_console",
      payloadProof: { inputHash: before ? await sha256(canonical(before)) : "", outputHash: policyHash },
      metadata: { version, reason, change: before ? describeChange(before, policy) : "initial" },
    });
    this.onSealed(sealed);

    this.policyNow = policy;
    this.policyVersionNow = version;
    this.guard.updatePolicy(this.guardPolicy(policy));
    this.broadcast({ type: "policy", version });
    return { version, evidence: { seq: sealed.seal.seq, hash: sealed.seal.hash } };
  }

  /** The policy as shown to people: decoy values are never included. */
  publicPolicy() {
    const { decoys, ...rest } = this.policyNow;
    return {
      ...rest,
      version: this.policyVersionNow,
      mode: rest.mode ?? "enforce",
      untrustedSensitiveAction: rest.untrustedSensitiveAction ?? "review",
      decoyCount: decoys?.length ?? 0,
      defaultTool: rest.defaultTool ?? null,
      protectedResources: this.protectedResources(),
      customProtectedResources: rest.protectedResources ?? [],
      escalation: rest.escalation ?? { maxViolations: 3, windowSec: 600 },
      baseline: rest.baseline ?? { warmup: 20, action: "review" },
      approvalTimeoutSec: this.rt.approvalTimeoutSec,
      anchorIntervalSec: this.rt.anchorIntervalSec,
    };
  }

  // ── Learning from flagged actions ─────────────────────────────────────────

  async watchReview(): Promise<WatchReview> {
    return buildWatchReview(await this.readChain(), this.policyNow);
  }

  /** Seal a person's verdict on a flagged or blocked action. The latest verdict for an entry counts. */
  async recordFeedback(seq: number, label: FeedbackLabel, by: string, note = ""): Promise<{ seq: number; hash: string }> {
    const errors: string[] = [];
    if (label !== "real" && label !== "false_alarm") errors.push('label must be "real" or "false_alarm"');
    if (!by.trim()) errors.push("Who is reviewing is required");
    if (errors.length) throw Object.assign(new Error(errors.join("; ")), { status: 400 });
    const item = (await this.watchReview()).items.find((i) => i.seq === seq);
    if (!item) throw Object.assign(new Error(`Entry ${seq} is not a flagged or blocked action`), { status: 404 });
    const sealed = await record(this.store, {
      traceId: `feedback_${seq}`,
      at: new Date().toISOString(),
      subjectId: by.trim(),
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "watch_feedback",
      summary: `${by.trim()} marked entry ${seq} (${item.agentId} → ${item.tool}) as ${label === "real" ? "a real problem" : "a false alarm"}${note.trim() ? `: ${note.trim()}` : ""}`,
      outcome: "ok",
      provider: "witness_console",
      metadata: { seq, label, ...(note.trim() ? { note: note.trim().slice(0, 500) } : {}), rules: [...new Set(item.findings.map((f) => f.rule))] },
    });
    this.onSealed(sealed);
    return { seq: sealed.seal.seq, hash: sealed.seal.hash };
  }

  /** Seal a minimal, caller-reported direct-provider fallback without storing prompts or provider error bodies. */
  async reportProviderFallback(input: unknown, agentId: string): Promise<{ seq: number; hash: string }> {
    const b = input as Record<string, unknown> | null;
    const text = (value: unknown, pattern: RegExp, max: number) => typeof value === "string" && value.length <= max && pattern.test(value);
    if (!b || typeof b !== "object" || Array.isArray(b)) throw Object.assign(new Error("Send a JSON object describing the fallback"), { status: 400 });
    if (!text(b.traceId, /^[\w.:/-]{1,128}$/, 128)) throw Object.assign(new Error("traceId must be 1–128 safe characters"), { status: 400 });
    if (!text(b.provider, /^[\w.-]{1,80}$/, 80)) throw Object.assign(new Error("provider must be a short provider name"), { status: 400 });
    if (!text(b.model, /^[\w.-]{1,120}$/, 120)) throw Object.assign(new Error("model must be a short model name"), { status: 400 });
    if (!Number.isInteger(b.gatewayStatus) || Number(b.gatewayStatus) < 400 || Number(b.gatewayStatus) > 599) throw Object.assign(new Error("gatewayStatus must be an HTTP error status from 400 to 599"), { status: 400 });
    if (b.gatewaySource !== "gateway") throw Object.assign(new Error("Direct fallback should only be reported for x-witness-source: gateway"), { status: 400 });
    if (b.reason !== undefined && !["gateway_error", "timeout", "network_error"].includes(String(b.reason))) throw Object.assign(new Error("reason must be gateway_error, timeout or network_error"), { status: 400 });
    if (b.requestId !== undefined && !text(b.requestId, /^[\w.:/-]{1,160}$/, 160)) throw Object.assign(new Error("requestId must contain only safe identifier characters"), { status: 400 });
    const status = Number(b.gatewayStatus);
    const metadata = {
      providerStatus: status,
      diagnosticClass: "gateway_fallback",
      gatewaySource: "gateway",
      ...(b.reason ? { fallbackReason: String(b.reason) } : {}),
      ...(b.requestId ? { gatewayRequestId: String(b.requestId) } : {}),
    };
    const sealed = await record(this.store, {
      traceId: String(b.traceId),
      at: new Date().toISOString(),
      subjectId: agentId,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "provider_fallback",
      summary: `Application reported direct provider fallback after Witness gateway HTTP ${status} (${String(b.provider)} · ${String(b.model)})`,
      outcome: "ok",
      provider: String(b.provider),
      model: String(b.model),
      metadata,
    });
    this.onSealed(sealed);
    return { seq: sealed.seal.seq, hash: sealed.seal.hash };
  }

  /** Apply chosen suggestions as a new policy version, sealed like any other change. */
  async applySuggestions(ids: readonly string[], actor: string, reason: string) {
    if (!Array.isArray(ids) || !ids.length || ids.some((i) => typeof i !== "string")) throw Object.assign(new Error("Choose at least one suggestion"), { status: 400 });
    const review = await this.watchReview();
    return this.updatePolicy(applySuggestions(this.policyNow, review.suggestions, ids), actor, reason);
  }

  /** Seal a console sign-in: who, how and from where. */
  async recordAccess(who: string, how: string, from: string): Promise<void> {
    const sealed = await record(this.store, {
      traceId: `signin_${Date.now()}`,
      at: new Date().toISOString(),
      subjectId: who,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "console_sign_in",
      summary: `${who} signed in to the console with ${how}, from ${from}`,
      outcome: "ok",
      provider: "witness_console",
      metadata: { how, from },
    });
    this.onSealed(sealed);
  }

  /** Someone was invited, removed or given a different role. Sealed so access changes are on the record. */
  async recordAccessChange(who: string, summary: string, from: string): Promise<void> {
    const sealed = await record(this.store, {
      traceId: `access_${Date.now()}`,
      at: new Date().toISOString(),
      subjectId: who,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "access_changed",
      summary,
      outcome: "ok",
      provider: "witness_console",
      metadata: { from },
    });
    this.onSealed(sealed);
  }

  /** Someone took a copy of the evidence. Sealed first, so the copy they get shows that it was taken. */
  async recordExport(who: string, from: string): Promise<void> {
    const sealed = await record(this.store, {
      traceId: `export_${Date.now()}`,
      at: new Date().toISOString(),
      subjectId: who,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "evidence_exported",
      summary: `${who} exported the evidence as a bundle, from ${from}`,
      outcome: "ok",
      provider: "witness_console",
      metadata: { from },
    });
    this.onSealed(sealed);
  }

  // ── Personal data ─────────────────────────────────────────────────────────

  /**
   * Every action that touched one person's data, found by fingerprint. The
   * search itself is sealed, with who searched; the value searched for is not.
   */
  async personalDataLookup(value: string, by: string) {
    if (!value.trim()) throw Object.assign(new Error("Say whose data to look for: an email, phone number or ID"), { status: 400 });
    if (!by.trim()) throw Object.assign(new Error("Who is searching is required"), { status: 400 });
    const fingerprint = personalFingerprint(this.policyNow.tenantId, value);
    const matches: { seq: number; at: string; agentId: string; operation: string; tool?: string; summary: string; kinds: readonly string[]; decision: string; watchOnly?: string }[] = [];
    for await (const e of this.store.all()) {
      const pd = e.security?.personalData;
      if (!pd || !(pd.fingerprints.includes(fingerprint) || pd.person === fingerprint || pd.recipient === fingerprint || pd.recipients?.includes(fingerprint))) continue;
      matches.push({
        seq: e.seal.seq, at: e.at, agentId: e.subjectId, operation: e.operation, summary: e.summary,
        kinds: (pd.recipient === fingerprint || pd.recipients?.includes(fingerprint)) && !pd.fingerprints.includes(fingerprint) ? [...pd.kinds, "recipient"] : pd.kinds,
        decision: e.operation === "tool_call_blocked" ? "blocked" : e.security!.decision,
        ...(e.actionMetadata?.toolName ? { tool: e.actionMetadata.toolName } : {}),
        ...(e.security?.watchOnly ? { watchOnly: e.security.watchOnly.wouldHave } : {}),
      });
    }
    const sealed = await record(this.store, {
      traceId: `lookup_${Date.now()}`,
      at: new Date().toISOString(),
      subjectId: by.trim(),
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "personal_data_lookup",
      summary: `${by.trim()} looked up which AI actions touched one person's data: ${matches.length} found`,
      outcome: "ok",
      provider: "witness_console",
      metadata: { matches: matches.length },
    });
    this.onSealed(sealed);
    return { fingerprint, matches, evidence: { seq: sealed.seal.seq, hash: sealed.seal.hash } };
  }

  // ── Evidence, anchoring, verification ─────────────────────────────────────

  count(): number { return this.store.count(); }

  /** Every entry, in memory. Fine for tests and small logs; APIs use pages. */
  async readChain(): Promise<SealedEntry[]> {
    const out: SealedEntry[] = [];
    for await (const e of this.store.all()) out.push(e);
    return out;
  }

  async readAnchors(): Promise<AnchorRecord[]> {
    if (!fs.existsSync(this.anchorsPath)) return [];
    const raw = await fsp.readFile(this.anchorsPath, "utf-8");
    return raw.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as AnchorRecord);
  }

  /** Anchor every entry not yet covered by a receipt. Returns null when there is nothing new. */
  async anchorNow(): Promise<AnchorRecord | null> {
    if (this.anchoring) return null;
    this.anchoring = true;
    try {
      const anchors = await this.readAnchors();
      const last = anchors[anchors.length - 1];
      const fromSeq = last ? last.receipt.lastSeq + 1 : 0;
      const entries = await this.store.range(fromSeq, this.store.count() - 1);
      if (entries.length === 0) {
        await this.copyReceipts(anchors); // Retry copies that failed earlier.
        return null;
      }

      let tsa: TimestampAuthorityClient = this.rt.offlineTsa
        ? new LocalMockTSA("PegBit Local Dev TSA (mock)")
        : new HttpRFC3161Client(this.rt.tsaUrl ?? "http://timestamp.digicert.com", "DigiCert Public TSA (RFC 3161)");
      let publicTsa = !this.rt.offlineTsa;
      const batchId = `batch_${String(fromSeq).padStart(6, "0")}_${entries[entries.length - 1]!.seal.seq}`;
      let anchored;
      try {
        anchored = await anchorBatch(batchId, entries, tsa);
      } catch (err) {
        // Never lose an anchoring run: fall back, and say so on the receipt.
        this.rt.log(`[${this.id}] [Anchor] Public TSA failed (${err instanceof Error ? err.message : err}); using local mock for this batch`);
        tsa = new LocalMockTSA("PegBit Local Dev TSA (mock, public TSA unreachable)");
        publicTsa = false;
        anchored = await anchorBatch(batchId, entries, tsa);
      }

      const prevRecordHash = last ? last.recordHash : "genesis";
      const recordHash = await sha256(canonical({ receipt: anchored.receipt, prevRecordHash, publicTsa }));
      const rec: AnchorRecord = { receipt: anchored.receipt, prevRecordHash, recordHash, publicTsa };
      await fsp.appendFile(this.anchorsPath, JSON.stringify(rec) + "\n", "utf-8");
      this.broadcast({ type: "anchor", anchor: rec });
      this.rt.log(`[${this.id}] [Anchor] Seq ${anchored.receipt.firstSeq}-${anchored.receipt.lastSeq} timestamped by ${anchored.receipt.tsaAuthority}`);
      await this.copyReceipts([...anchors, rec]);
      return rec;
    } finally {
      this.anchoring = false;
    }
  }

  /**
   * Copy every receipt not yet confirmed to each off-server target. Copies are
   * write-once and idempotent, so a retry after a failure is safe. A failed
   * copy never stops anchoring; it is logged, shown in status and retried.
   */
  private async copyReceipts(anchors: readonly AnchorRecord[]): Promise<void> {
    for (const t of this.rt.receiptCopies ?? []) {
      const s = this.copyState.get(t.name) ?? { copied: new Set<string>(), lastError: null as string | null, lastAt: null as string | null };
      this.copyState.set(t.name, s);
      for (const a of anchors) {
        if (s.copied.has(a.recordHash)) continue;
        try {
          await t.put(receiptKey(this.id, a.receipt.firstSeq, a.receipt.batchId), JSON.stringify(a, null, 2) + "\n");
          s.copied.add(a.recordHash);
          s.lastError = null;
          s.lastAt = new Date().toISOString();
        } catch (err) {
          s.lastError = err instanceof Error ? err.message : String(err);
          this.rt.log(`[${this.id}] [Anchor] Could not copy receipt ${a.receipt.batchId} to ${t.name}: ${s.lastError} (will retry)`);
          break; // Keep order: later receipts wait for this one.
        }
      }
    }
  }

  /** How far off-server receipt copies have got, per target. */
  receiptCopyStatus(total: number) {
    return (this.rt.receiptCopies ?? []).map((t) => {
      const s = this.copyState.get(t.name);
      return { target: t.name, copied: s?.copied.size ?? 0, behind: Math.max(0, total - (s?.copied.size ?? 0)), lastError: s?.lastError ?? null, lastCopiedAt: s?.lastAt ?? null };
    });
  }

  /** Verify the chain and every anchor receipt against the entries it covers. */
  async verify() {
    const chainReport = fs.existsSync(this.evidencePath)
      ? await verifyStreamingEvidenceFile(this.evidencePath)
      : { ok: true, totalEntries: 0, firstSeq: null, lastSeq: null, verifiedAt: new Date().toISOString() };
    const anchors = await this.readAnchors();
    // Receipts are checked against the file on disk, never the in-memory copy:
    // an edited and fully re-sealed file must fail here, not be vouched for by
    // the server's own cache of what it once wrote.
    const onDisk = await this.entriesOnDisk(anchors.length ? anchors[anchors.length - 1]!.receipt.lastSeq : -1);
    const anchorResults: { batchId: string; ok: boolean; reason?: string; publicTsa: boolean; timestamp?: { trusted: boolean; authority?: string; genTime?: string; root?: string } }[] = [];
    let prev = "genesis";
    for (const a of anchors) {
      const linkOk = a.prevRecordHash === prev && a.recordHash === (await sha256(canonical({ receipt: a.receipt, prevRecordHash: a.prevRecordHash, publicTsa: a.publicTsa })));
      const covered: SealedEntry[] = [];
      for (let s = a.receipt.firstSeq; s <= a.receipt.lastSeq; s++) { const e = onDisk.get(s); if (e) covered.push(e); }
      const check = linkOk ? await verifyAnchorReceipt(a.receipt, covered) : { ok: false, reason: "Anchor receipt chain broken: a receipt was removed or edited" };
      const ts = "timestamp" in check ? check.timestamp : undefined;
      anchorResults.push({
        batchId: a.receipt.batchId, ok: check.ok, reason: check.reason, publicTsa: a.publicTsa,
        ...(ts ? { timestamp: { trusted: ts.trusted, ...(ts.authority ? { authority: ts.authority, genTime: ts.genTime, root: ts.root } : {}) } } : {}),
      });
      prev = a.recordHash;
    }
    const lastAnchored = anchors.length ? anchors[anchors.length - 1]!.receipt.lastSeq : -1;
    return {
      ok: chainReport.ok && anchorResults.every((r) => r.ok),
      chain: chainReport,
      anchors: anchorResults,
      receiptCopies: this.receiptCopyStatus(anchors.length),
      unanchoredEntries: Math.max(0, this.store.count() - 1 - lastAnchored),
    };
  }

  /** Entries up to `lastSeq`, read fresh from the evidence file (not the store's cache). */
  private async entriesOnDisk(lastSeq: number): Promise<Map<number, SealedEntry>> {
    const out = new Map<number, SealedEntry>();
    if (lastSeq < 0 || !fs.existsSync(this.evidencePath)) return out;
    const lines = readline.createInterface({ input: fs.createReadStream(this.evidencePath, "utf-8"), crlfDelay: Infinity });
    for await (const line of lines) {
      if (!line.trim()) continue;
      let e: SealedEntry;
      try { e = JSON.parse(line) as SealedEntry; } catch { continue; } // The chain check reports unreadable lines.
      if (e.seal?.seq === undefined) continue;
      if (e.seal.seq > lastSeq) break;
      out.set(e.seal.seq, e);
    }
    return out;
  }

  // ── Approvals ─────────────────────────────────────────────────────────────

  pendingApprovals(): PendingApproval[] {
    return [...this.approvals.values()].map((a) => a.approval);
  }

  /**
   * Record a person's answer. A denial by anyone ends it. Two-person approvals
   * need two different named people; the first approval is sealed and the
   * request keeps waiting for the second.
   */
  async resolveApproval(id: string, approved: boolean, approverId: string, named = true): Promise<{ found: boolean; done?: boolean; error?: string; waitingFor?: number }> {
    const pending = this.approvals.get(id);
    if (!pending) return { found: false };
    const a = pending.approval;
    if (!approved || a.needed <= 1) {
      pending.settle({ approved, approverId });
      return { found: true, done: true };
    }
    // Two people: each must be a real, distinct identity, not two names typed on one shared key.
    if (!named) return { found: true, error: "Two-person approvals need people signed in as themselves or named keys" };
    const who = approverId.trim().toLowerCase();
    if (a.approvedBy.some((p) => p.toLowerCase() === who)) return { found: true, error: `${approverId} has already approved: a second, different person must approve` };
    const approvedBy = [...a.approvedBy, approverId];
    if (approvedBy.length >= a.needed) {
      pending.settle({ approved: true, approverId: approvedBy.join(" and ") });
      return { found: true, done: true };
    }
    pending.approval = { ...a, approvedBy };
    const sealed = await record(this.store, {
      traceId: a.sessionId,
      at: new Date().toISOString(),
      subjectId: approverId,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "approval_partial",
      summary: `${approverId} approved ${a.agentId} → ${a.tool}; waiting for a second person`,
      outcome: "ok",
      provider: "witness_console",
      actionMetadata: { toolName: a.tool },
      metadata: { approvalId: a.id, approvedBy, needed: a.needed },
    });
    this.onSealed(sealed);
    this.broadcast({ type: "approval_progress", approval: pending.approval });
    return { found: true, done: false, waitingFor: a.needed - approvedBy.length };
  }

  /**
   * The guard's approver: seal that a person was asked, show the request on
   * the console, and wait for Approve or Deny. No answer in time is a refusal.
   */
  private async requestApproval(request: ApprovalRequest): Promise<{ approved: boolean; approverId: string }> {
    // Two people take longer to reach than one.
    const timeoutSec = this.rt.approvalTimeoutSec * (request.approvalsNeeded === 2 ? 2 : 1);
    const now = Date.now();
    const approval: PendingApproval = {
      id: nodeCrypto.randomUUID(),
      agentId: request.agentId,
      sessionId: request.sessionId,
      tool: request.tool,
      args: request.args,
      riskScore: request.verdict.riskScore,
      reasons: request.verdict.findings.map((f) => f.description),
      requestedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutSec * 1000).toISOString(),
      needed: request.approvalsNeeded,
      approvedBy: [],
    };

    const asked = await record(this.store, {
      traceId: request.sessionId,
      at: approval.requestedAt,
      subjectId: request.agentId,
      tenantId: this.policyNow.tenantId,
      ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
      operation: "approval_requested",
      summary: `Human approval requested: ${request.agentId} → ${request.tool} (${approval.reasons[0] ?? "policy"})`,
      outcome: "flagged",
      provider: "witness_guard",
      payloadProof: { inputHash: await sha256(canonical(request.args ?? null)), outputHash: "" },
      actionMetadata: { toolName: request.tool },
      security: request.verdict,
    });
    this.onSealed(asked);

    const answer = await new Promise<{ approved: boolean; approverId: string }>((resolve) => {
      const settle = (a: { approved: boolean; approverId: string }) => {
        clearTimeout(timer);
        this.approvals.delete(approval.id);
        resolve(a);
      };
      const timer = setTimeout(() => settle({ approved: false, approverId: `no response within ${timeoutSec}s` }), timeoutSec * 1000);
      this.approvals.set(approval.id, { approval, settle });
      this.broadcast({ type: "approval_request", approval });
    });
    this.broadcast({ type: "approval_resolved", id: approval.id, ...answer });
    return answer;
  }

  // ── Vendor audit-log import ───────────────────────────────────────────────

  /**
   * Seal activity exported by another AI product (ChatGPT Enterprise,
   * Microsoft 365 Copilot, an internal platform) so evidence for every AI sits
   * in one tamper-evident chain. Witness did not see these actions happen and
   * could not have blocked them; the entries say so. Re-importing the same
   * record is ignored.
   */
  async importRecords(source: string, records: readonly Record<string, unknown>[], actor: string): Promise<{ imported: number; duplicates: number; firstSeq?: number; lastSeq?: number }> {
    if (!/^[\w .:@/-]{1,80}$/.test(source)) throw Object.assign(new Error("source must be a short name, e.g. chatgpt-enterprise"), { status: 400 });
    if (!Array.isArray(records)) throw Object.assign(new Error("records must be a list"), { status: 400 });
    if (records.length > 10_000) throw Object.assign(new Error("At most 10,000 records per request"), { status: 413 });
    let imported = 0, duplicates = 0, firstSeq: number | undefined, lastSeq: number | undefined;
    const importedAt = new Date().toISOString();
    for (const r of records) {
      const inputHash = await sha256(canonical(r ?? null));
      if (this.importedHashes.has(inputHash)) { duplicates++; continue; }
      const f = pickFields(r);
      const sealed = await record(this.store, {
        traceId: `import_${source}`,
        at: f.time ?? importedAt,
        subjectId: f.actor ?? source,
        tenantId: this.policyNow.tenantId,
        ...(this.policyNow.systemId ? { systemId: this.policyNow.systemId } : {}),
        operation: "vendor_event",
        summary: `${source}: ${f.action ?? "event"}${f.target ? ` on ${f.target}` : ""}${f.actor ? ` by ${f.actor}` : ""}`.slice(0, 300),
        outcome: "ok",
        provider: source,
        payloadProof: { inputHash, outputHash: "" },
        sources: [{ documentId: f.id ?? inputHash.slice(0, 16), label: source }],
        metadata: { importedAt, importedBy: actor, vendor: source, action: f.action, actor: f.actor, target: f.target, originalTime: f.time, observedBy: "vendor export (not seen or controlled by Witness)" },
      });
      this.importedHashes.add(inputHash);
      this.onSealed(sealed);
      imported++;
      firstSeq ??= sealed.seal.seq;
      lastSeq = sealed.seal.seq;
    }
    return { imported, duplicates, firstSeq, lastSeq };
  }

  // ── Live feed ─────────────────────────────────────────────────────────────

  async subscribe(res: http.ServerResponse, window = 5000): Promise<void> {
    this.clients.add(res);
    res.write(`data: ${JSON.stringify({
      type: "init",
      workspace: this.id,
      chain: await this.store.recent(window),
      total: this.store.count(),
      anchors: await this.readAnchors(),
      approvals: this.pendingApprovals(),
      policyVersion: this.policyVersionNow,
      live: true,
    })}\n\n`);
  }

  unsubscribe(res: http.ServerResponse): void {
    this.clients.delete(res);
  }

  subscriberCount(): number { return this.clients.size; }

  /** When each agent last did anything, for the watchdog's "an agent went silent" check. */
  agentsLastSeen(): Record<string, string> {
    return Object.fromEntries(this.lastSeen);
  }

  onSealed(entry: SealedEntry): void {
    // The guard and the gateway can both report the same sealed entry.
    if (this.emitted.has(entry.seal.hash)) return;
    this.emitted.add(entry.seal.hash);
    this.tipNow = { seq: entry.seal.seq, hash: entry.seal.hash };
    this.monitor.onSealed(entry);
    this.trackProviderFailure(entry, true);
    if (entry.security) this.lastSeen.set(entry.subjectId, entry.at);
    if (this.emitted.size > 2000) this.emitted.delete(this.emitted.values().next().value!);
    this.broadcast({ type: "append", block: entry });
    // Fire and forget: the decision is already sealed; delivery must not delay it.
    if (this.alerts.size > 0) void this.alerts.dispatchEntry(entry);
  }

  /** Track provider failures per provider/model/class and alert on configured spikes. */
  private trackProviderFailure(entry: SealedEntry, allowAlert: boolean): void {
    const fallbackReport = entry.operation === "provider_fallback";
    if (!(["model_response", "proxy_stream"].includes(entry.operation)) && !fallbackReport) return;
    if (!fallbackReport && entry.outcome !== "failed") return;
    const metadata = entry.metadata ?? {};
    const status = Number(metadata.providerStatus);
    if (!(status >= 400)) return;
    const provider = entry.provider ?? "unknown_provider";
    const model = entry.model ?? "unknown_model";
    const diagnosticClass = String(metadata.diagnosticClass ?? `http_${status}`);
    const key = `${provider}|${model}|${diagnosticClass}`;
    const now = Date.now();
    const configuredSettings = this.config.providerErrorAlerts;
    const settings = configuredSettings === false ? undefined : configuredSettings;
    const windowMs = (settings?.windowSec ?? 300) * 1000;
    const times = (this.providerFailureTimes.get(key) ?? []).filter((at) => now - at <= windowMs);
    times.push(Date.parse(entry.at) || now);
    this.providerFailureTimes.set(key, times);
    if (!allowAlert || configuredSettings === false) return;
    const threshold = settings?.threshold ?? 5;
    const cooldownMs = (settings?.cooldownSec ?? 900) * 1000;
    const lastAlert = this.providerFailureAlertedAt.get(key) ?? 0;
    if (times.length < threshold || now - lastAlert < cooldownMs) return;
    this.providerFailureAlertedAt.set(key, now);
    const fallbackSpike = diagnosticClass === "gateway_fallback";
    const alert: WitnessAlert = {
      id: `provider-error-spike:${entry.seal.hash}`,
      at: entry.at,
      severity: "warning",
      title: `${times.length} ${fallbackSpike ? "direct fallbacks" : "provider errors"} for ${model} in ${settings?.windowSec ?? 300}s`,
      detail: fallbackSpike
        ? `The application reported ${times.length} direct-provider fallbacks after Witness gateway HTTP ${status} in the last ${settings?.windowSec ?? 300} seconds. Check Activity for the related reports. Witness did not observe the direct calls.`
        : `${provider} returned HTTP ${status} (${diagnosticClass}) ${times.length} times in the last ${settings?.windowSec ?? 300} seconds. Check the Activity view for request IDs and structured error fields. This alert reports a spike; it does not establish a root cause.`,
      operation: "provider_error_spike",
      agentId: entry.subjectId,
      sessionId: entry.traceId,
      tenantId: entry.tenantId,
      ...(entry.systemId ? { systemId: entry.systemId } : {}),
      riskScore: 0,
      findings: [],
      evidence: { seq: entry.seal.seq, hash: entry.seal.hash },
      ...(this.rt.dashboardUrl ? { dashboardUrl: this.rt.dashboardUrl } : {}),
    };
    if (this.alerts.size > 0) void this.alerts.send(alert);
    else this.rt.log(`[${this.id}] Provider error spike: ${alert.detail}`);
  }

  private broadcast(data: unknown): void {
    const payload = `data: ${JSON.stringify(data)}\n\n`;
    for (const c of this.clients) {
      try { c.write(payload); } catch { this.clients.delete(c); }
    }
  }

  /** One line per workspace for the console's workspace list. */
  async summary() {
    const anchors = await this.readAnchors();
    return {
      id: this.id,
      name: this.name,
      tenantId: this.policyNow.tenantId,
      systemId: this.policyNow.systemId ?? null,
      entries: this.store.count(),
      agents: Object.keys(this.policyNow.agents).length,
      frozenAgents: this.guard.frozenAgents().size,
      pendingApprovals: this.approvals.size,
      lastAnchor: anchors[anchors.length - 1]?.receipt.anchoredAt ?? null,
      policyVersion: this.policyVersionNow,
      gatewayPort: this.proxyPortNow ?? null,
    };
  }
}

/** Plain-language summary of what changed between two policies. */
export function describeChange(a: WitnessPolicyFile, b: WitnessPolicyFile): string {
  const bits: string[] = [];
  const diffKeys = (x: Record<string, unknown>, y: Record<string, unknown>, label: string) => {
    const added = Object.keys(y).filter((k) => !(k in x));
    const removed = Object.keys(x).filter((k) => !(k in y));
    const changed = Object.keys(y).filter((k) => k in x && canonical(x[k]) !== canonical(y[k]));
    if (added.length) bits.push(`${label} added: ${added.join(", ")}`);
    if (removed.length) bits.push(`${label} removed: ${removed.join(", ")}`);
    if (changed.length) bits.push(`${label} changed: ${changed.join(", ")}`);
  };
  diffKeys(a.agents, b.agents, "agents");
  diffKeys(a.tools, b.tools, "tools");
  for (const k of ["untrustedSensitiveAction", "defaultTool", "protectedResources", "escalation", "baseline"] as const) {
    if (canonical(a[k] ?? null) !== canonical(b[k] ?? null)) bits.push(`${k} changed`);
  }
  if ((a.decoys?.length ?? 0) !== (b.decoys?.length ?? 0)) bits.push("decoys changed");
  return bits.join("; ") || "no effective change";
}

/** Finds the usual fields in a vendor audit record, whatever the vendor calls them. */
function pickFields(r: Record<string, unknown>) {
  const pick = (...keys: string[]) => {
    for (const k of keys) {
      const v = k.split(".").reduce<unknown>((o, part) => (o && typeof o === "object" ? (o as Record<string, unknown>)[part] : undefined), r);
      if (v !== undefined && v !== null && v !== "") return String(v).slice(0, 200);
    }
    return undefined;
  };
  const rawTime = pick("timestamp", "time", "created_at", "createdAt", "event_time", "eventTime", "CreationTime", "date", "occurred_at");
  const asNumber = rawTime && /^\d{10,13}$/.test(rawTime) ? Number(rawTime) * (rawTime.length === 10 ? 1000 : 1) : NaN;
  const parsed = !Number.isNaN(asNumber) ? asNumber : rawTime ? Date.parse(rawTime) : NaN;
  return {
    id: pick("id", "event_id", "eventId", "Id", "uuid"),
    time: Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString(),
    actor: pick("actor.email", "actor.name", "user.email", "user_email", "userEmail", "UserId", "user", "actor", "principal", "agent"),
    action: pick("action", "event_type", "eventType", "type", "Operation", "operation", "event", "activity"),
    target: pick("target", "resource", "object", "tool", "ObjectId", "workload", "Workload"),
  };
}
