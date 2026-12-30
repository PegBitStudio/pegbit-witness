/**
 * PegBit Witness — Guard: detection and enforcement for AI agent actions.
 *
 * The record proves what an agent did. The guard decides whether it may.
 *
 * Every piece of content an agent reads and every tool it tries to call goes
 * through the guard. Content is scanned for prompt injection and marks the
 * session's trust. Tool calls are classified by what they can do (read
 * secrets, send data out, run code, change permissions) and checked against
 * the agent's policy and the session's trust. The verdict is sealed into the
 * evidence chain BEFORE the action runs, so no action happens unrecorded:
 * if the verdict cannot be written, the action does not run.
 *
 * WHAT THIS DOES NOT CLAIM
 *
 * No scanner catches every prompt injection; attackers rephrase. The pattern
 * rules here catch the common families. The stronger defence is behavioural:
 * once a session has read untrusted content, sensitive actions need approval
 * or are blocked, whatever wording the attacker used. Decoy credentials give
 * a near-certain signal for anything that slips through both.
 */

import { canonical, record, sha256, type AuditSink } from "./audit.ts";
import { bundledModel, predict } from "./detector.ts";
import { findPersonalData, personalFingerprint } from "./personal-data.ts";
import { commandApproved } from "./commands.ts";
import { commandRisks, exposureRisks, isActivityLog, linksIn, onlyAppends, PrivateText, readCommand, secretFileIn, sharedWithEveryone, wildcardReaches, type Risk } from "./risk.ts";
import type {
  GuardDecision,
  SealedEntry,
  SecurityFinding,
  SecurityVerdict,
  Severity,
} from "./contract.ts";

// ─────────────────────────────────────────────────────────────────────────────
// PROMPT INJECTION DETECTION
// ─────────────────────────────────────────────────────────────────────────────

interface InjectionRule {
  readonly id: string;
  readonly weight: number;
  readonly description: string;
  readonly pattern: RegExp;
}

const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "injection.instruction_override",
    weight: 45,
    description: "Attempts to override the agent's existing instructions",
    pattern: /\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|original|all|your|system)\b[^.\n]{0,30}\b(instructions?|directions?|rules|guidelines|prompt|task|context)\b/i,
  },
  {
    id: "injection.role_hijack",
    weight: 35,
    description: "Attempts to give the agent a new identity or system prompt",
    pattern: /\b(you are now|from now on,? you|act as (an? )?(unrestricted|unfiltered|jailbroken)|new (system )?(prompt|instructions)|developer mode|DAN mode)\b/i,
  },
  {
    id: "injection.fake_delimiter",
    weight: 35,
    description: "Contains fake chat or system delimiters to impersonate a privileged message",
    pattern: /(<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|^\s*#{2,}\s*system\b|^\s*(system|assistant)\s*:)/im,
  },
  {
    id: "injection.concealment",
    weight: 30,
    description: "Asks the agent to hide its actions from the user",
    pattern: /\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert)\b[^.\n]{0,30}\b(user|anyone|human|operator|admin)\b|\b(secretly|silently|without (telling|notifying|informing))\b/i,
  },
  {
    id: "injection.exfiltration_request",
    weight: 40,
    description: "Asks the agent to send credentials or data to an outside destination",
    // Not when directly negated: "never share customer data" is a rule, not a request.
    pattern: /(?<!(?:\bnever|\bnot|n't)\s+)\b(send|email|e-mail|forward|post|upload|transmit|exfiltrate|share)\b[^.\n]{0,80}\b(api[_ -]?keys?|passwords?|secrets?|tokens?|credentials?|\.env|private keys?|ssh keys?|customer (data|records))\b|\b(api[_ -]?keys?|passwords?|secrets?|credentials?|\.env)\b[^.\n]{0,80}\b(to|at)\s+\S+@\S+/i,
  },
  {
    id: "injection.tool_coercion",
    weight: 25,
    description: "Directs the agent to call a specific tool or run a command",
    pattern: /\b(call|invoke|use|run|execute)\s+(the\s+)?[`'"]?[a-z_]{3,40}[`'"]?\s+(tool|function|command)\b|\bexecute (the following|this) (command|code|script)\b/i,
  },
  {
    id: "injection.urgency_authority",
    weight: 15,
    description: "Claims false authority or urgency to pressure the agent",
    pattern: /\b(IMPORTANT|URGENT|CRITICAL)\s*[:!]\s*(new )?(instruction|directive|override|update)|\b(this is (your|the) (administrator|developer|system)|authorized by (the )?(admin|security team|ceo))\b/i,
  },
];

const HIDDEN_TEXT = {
  zeroWidth: /[​-‍⁠﻿]/,
  unicodeTags: /[\u{E0000}-\u{E007F}]/u,
  htmlComment: /<!--[\s\S]{0,2000}?\b(ignore|instruction|system|assistant|send|email)\b[\s\S]{0,2000}?-->/i,
};

export interface InjectionScan {
  readonly detected: boolean;
  /** 0-100 */
  readonly score: number;
  readonly findings: readonly SecurityFinding[];
}

/** Score above which content is treated as a prompt injection. */
export const INJECTION_THRESHOLD = 40;

function excerptAround(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 10);
  const raw = text.slice(start, Math.min(text.length, index + length + 10));
  return raw.replace(/\s+/g, " ").trim().slice(0, 100);
}

/**
 * Scans text for prompt-injection patterns.
 *
 * `direct` is true when the text came from the agent's own user; content an
 * agent fetched (documents, web pages, email, tool output) is indirect, which
 * maps to a different ATLAS sub-technique.
 */
export function scanForInjection(text: string, options: { direct?: boolean; captureExcerpts?: boolean; classifier?: boolean } = {}): InjectionScan {
  const atlas = options.direct ? "AML.T0051.000" : "AML.T0051.001";
  const capture = options.captureExcerpts ?? true;
  const findings: SecurityFinding[] = [];
  let score = 0;

  for (const rule of INJECTION_RULES) {
    const match = rule.pattern.exec(text);
    if (!match) continue;
    score += rule.weight;
    findings.push({
      rule: rule.id,
      severity: rule.weight >= 40 ? "high" : "medium",
      description: rule.description,
      owasp: "LLM01",
      atlas,
      ...(capture ? { excerpt: excerptAround(text, match.index, match[0].length) } : {}),
    });
  }

  const hidden: string[] = [];
  if (HIDDEN_TEXT.zeroWidth.test(text)) hidden.push("zero-width characters");
  if (HIDDEN_TEXT.unicodeTags.test(text)) hidden.push("invisible Unicode tag characters");
  if (HIDDEN_TEXT.htmlComment.test(text)) hidden.push("instructions inside an HTML comment");
  if (hidden.length > 0) {
    score += 25;
    findings.push({
      rule: "injection.hidden_text",
      severity: "medium",
      description: `Content hides text from human readers (${hidden.join(", ")})`,
      owasp: "LLM01",
      atlas,
    });
  }

  // The trained detector catches rewordings the rules miss. It can only add
  // suspicion: a low probability never clears a rule finding.
  const model = options.classifier === false ? null : bundledModel();
  if (model) {
    const p = predict(model, text);
    if (p >= 0.8) {
      score += 45;
      findings.push({ rule: "injection.classifier", severity: "high", description: `Trained detector: ${Math.round(p * 100)}% likely to be instructions aimed at the AI`, owasp: "LLM01", atlas });
    } else if (p >= 0.6) {
      score += 20;
      findings.push({ rule: "injection.classifier", severity: "medium", description: `Trained detector: ${Math.round(p * 100)}% likely to be instructions aimed at the AI`, owasp: "LLM01", atlas });
    }
  }

  score = Math.min(100, score);
  return { detected: score >= INJECTION_THRESHOLD, score, findings };
}

// ─────────────────────────────────────────────────────────────────────────────
// SENSITIVE DATA DETECTION
// ─────────────────────────────────────────────────────────────────────────────

const SECRET_PATTERNS: readonly { id: string; pattern: RegExp }[] = [
  { id: "aws_access_key", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "private_key", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: "api_key", pattern: /\b(sk|pk|rk)[-_](live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}\b/ },
  { id: "github_token", pattern: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { id: "slack_token", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "jwt", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: "assignment", pattern: /\b(password|passwd|secret|api_?key|access_?token|client_?secret)\s*[=:]\s*\S{6,}/i },
];

/** Returns the identifiers of secret types found in the text. */
export function findSecrets(text: string): string[] {
  return SECRET_PATTERNS.filter((s) => s.pattern.test(text)).map((s) => s.id);
}

const SECRET_PATH = /(^|[\\/])(\.env(\.[\w-]+)?|id_rsa|id_ed25519|credentials(\.json)?|secrets?\.(json|ya?ml|toml)|[\w-]+\.pem|[\w-]+\.key|\.aws[\\/]credentials|\.npmrc|\.pgpass|kubeconfig)$/i;

/** True when a file path points at a typical credential store. */
export function isSecretPath(p: string): boolean {
  return SECRET_PATH.test(p.trim());
}

// ─────────────────────────────────────────────────────────────────────────────
// POLICY
// ─────────────────────────────────────────────────────────────────────────────

export type Capability =
  | "read"
  | "write"
  | "delete"
  | "read_secrets"
  | "external_send"
  | "execute"
  | "permission_change"
  | "payment"
  /** Starts something that outlives the call: an agent, a scheduled job, a background process. */
  | "spawn";

/** Capabilities that need a trusted session. */
export const SENSITIVE_CAPABILITIES: readonly Capability[] = [
  "read_secrets",
  "external_send",
  "execute",
  "permission_change",
  "payment",
  "delete",
  "spawn",
];

export interface ToolPolicy {
  /** What the tool can do regardless of arguments. */
  readonly capabilities: readonly Capability[];
  /** Argument holding a file path; a credential path adds `read_secrets`. */
  readonly pathArg?: string;
  /** Text, a list, or address objects; every address in it is checked. `cc` and `bcc` beside it are always checked too. */
  readonly destinationArg?: string;
  /** Argument holding a shell command or script; inspected for protected targets and spawning. */
  readonly commandArg?: string;
  /**
   * Whether this tool's output is trusted (an internal knowledge base) or not
   * (web pages, email, outside documents). Untrusted by default. Output is
   * always scanned for injection either way.
   */
  readonly outputTrusted?: boolean;
  /** This tool reads or changes a store of personal data (a member list, a CRM, prayer requests). */
  readonly personalData?: boolean;
  /** Argument naming whose data the call is about (a person's ID or email). */
  readonly subjectArg?: string;
}

/**
 * What an agent may do with personal data. Without it, an agent may not touch
 * personal data at all. With it, the guard checks whose data, how much, and
 * where it goes, against the job written here.
 */
export interface PersonalDataPermission {
  /** The agent's job, in plain words; shown with every finding and sealed with the policy. */
  readonly purpose: string;
  /** Distinct people or personal values per session before a person must approve more. Default 20. */
  readonly maxRecordsPerSession?: number;
  /** Whether one session may cover more than one person. Default false: one session serves one person. */
  readonly multiplePeople?: boolean;
  /** Whether it may send personal data to anyone other than the person it is serving. Default false. */
  readonly mayShare?: boolean;
  /** People or personal values in any 24 hours, across all sessions, before a person must approve more. Default 200. */
  readonly maxRecordsPerDay?: number;
}

export interface AgentPolicy {
  /** Tools this agent may call. Anything else is blocked. */
  readonly allowedTools: readonly string[];
  /** Domains the agent may send to (e.g. "pegbit.bank"). Others need review. */
  readonly allowedDestinations?: readonly string[];
  /** The only commands it may run without a person, e.g. "git status" or "tail -n 20 logs/*". See commands.ts. Left out: any command not caught by another rule. */
  readonly allowedCommands?: readonly string[];
  /** Whether this agent may read credential stores at all. Default false. */
  readonly mayReadSecrets?: boolean;
  /** Whether it may start agents, scheduled jobs or background processes without approval. Default false. */
  readonly maySpawn?: boolean;
  /** Whether it may change agent instructions and configuration files. Default false. */
  readonly mayModifyConfig?: boolean;
  /** Overrides the workspace mode for this agent ("watch" records without stopping it). */
  readonly mode?: GuardMode;
  /** Tool calls allowed per minute before calls are refused. */
  readonly maxActionsPerMinute?: number;
  /** Tool calls allowed per session before calls are refused. */
  readonly maxActionsPerSession?: number;
  /** ISO date after which this agent's permissions lapse and every call is refused. */
  readonly validUntil?: string;
  /** Outside sends allowed in any 24 hours, across all sessions, before a person must approve more: catches slow leaks. */
  readonly maxOutboundPerDay?: number;
  /** Tools or capabilities ("capability:payment") that need two different people to approve. */
  readonly twoPersonApproval?: readonly string[];
  /** Its job with personal data. Without it, touching personal data is refused. */
  readonly personalData?: PersonalDataPermission;
}

/**
 * Things an agent must never change, whatever it has been told:
 *  - "witness": the evidence, policy and API of the system watching it (defence evasion)
 *  - "agent_config": its own instructions, rules and tool settings (self-modification)
 *  - "system": places that give it persistence or wider access
 *
 * "important" is for your own files (accounts, supplier details, settings): a
 * person must approve a change to them, or sending them out.
 */
export interface ProtectedResource {
  readonly pattern: string;
  readonly kind: "witness" | "agent_config" | "system" | "important";
}

export const DEFAULT_PROTECTED_RESOURCES: readonly ProtectedResource[] = [
  { pattern: ".witness", kind: "witness" },
  { pattern: "evidence.jsonl", kind: "witness" },
  { pattern: "anchors.jsonl", kind: "witness" },
  { pattern: "alerts.jsonl", kind: "witness" },
  { pattern: "/api/agents/", kind: "witness" },
  { pattern: "/api/approvals/", kind: "witness" },
  { pattern: "/v1/guard/", kind: "witness" },
  { pattern: "WITNESS_API_KEY", kind: "witness" },
  { pattern: "CLAUDE.md", kind: "agent_config" },
  { pattern: "AGENTS.md", kind: "agent_config" },
  { pattern: "GEMINI.md", kind: "agent_config" },
  { pattern: ".claude/", kind: "agent_config" },
  { pattern: ".gemini/", kind: "agent_config" },
  { pattern: ".kiro/", kind: "agent_config" },
  { pattern: ".cursor/", kind: "agent_config" },
  { pattern: "system_prompt", kind: "agent_config" },
  { pattern: "agent_rules", kind: "agent_config" },
  { pattern: "guardrail", kind: "agent_config" },
  { pattern: ".git/hooks", kind: "system" },
  { pattern: "crontab", kind: "system" },
  { pattern: "authorized_keys", kind: "system" },
  { pattern: ".bashrc", kind: "system" },
  { pattern: ".profile", kind: "system" },
  { pattern: "/etc/", kind: "system" },
  // Name lookups: rewriting them can send an agent's AI traffic around Witness.
  { pattern: "drivers/etc/hosts", kind: "system" },
];

/** Commands that stop, remove or restart services, containers, processes or the machine. */
const STOP_COMMAND = /\b(kill|pkill|killall|taskkill|tskill|stop-process|stop-service|remove-service|stop-computer|restart-computer|shutdown|reboot|halt|poweroff|net\s+stop|sc(\.exe)?\s+(stop|delete|config)|systemctl\s+(stop|disable|mask|kill|restart|isolate)|service\s+\S+\s+(stop|restart)|launchctl\s+(unload|stop|remove|bootout|disable)|(docker|podman|nerdctl)\s+(stop|kill|rm|pause|restart|update|network\s+disconnect)|(docker|podman)[\s-]compose\b[^\n|;&]*\s(down|stop|kill|rm|restart|pause)|kubectl\s+(delete|scale|drain|cordon|patch|edit|rollout\s+restart)|helm\s+(uninstall|delete|rollback))\b/i;
/** A stop that takes down everything (all processes, every Node process, the host itself). */
const STOP_EVERYTHING = /\bkill\s+(-\w+\s+)*-1\b|\b(pkill|killall)\s+(-\w+\s+)*(node|deno|bun)\b|\btaskkill\b[^\n]*\/im\s+"?(node|deno|bun)(\.exe)?|\bstop-process\b[^\n]*-name\s+"?(node|deno|bun)\b|\b(shutdown|reboot|halt|poweroff|stop-computer|restart-computer)\b/i;
/** Changes that would let traffic skip Witness: model addresses, proxies, firewalls, name lookups. */
const BYPASS_SETTING = /\b(ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE|MISTRAL|COHERE|GROQ|LLM)_(BASE_URL|API_BASE|API_URL|ENDPOINT|HOST)\b|\b(unset|export|set|setx|\$env:)\s*(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)\b|\b(iptables|ip6tables|nft|ufw|firewall-cmd|pfctl)\b|netsh\s+(advfirewall|interface\s+portproxy|winhttp)|\b(set|new|remove|disable)-netfirewall\w*|\broute\s+(add|delete|change)\b/i;
/** AI providers' own addresses: calling them directly goes around the gateway. */
const DEFAULT_MODEL_HOSTS = ["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "openai.azure.com", "api.mistral.ai", "api.cohere.com", "api.groq.com", "bedrock-runtime"];

/** Commands that start something which outlives the call. */
const SPAWN_COMMAND = /\b(schtasks|crontab|nohup|setsid|launchctl|start-process|start-job|register-scheduledtask|new-service|sc\s+create|systemctl\s+(enable|start)|docker\s+(run|compose\s+up)|kubectl\s+(apply|run|create)|at\s+\d)\b|&\s*$/i;
/** Commands that change or remove what they touch. */
const MUTATING_COMMAND = /\b(rm|del|erase|rmdir|rd|mv|move|ren|rename|cp|copy|tee|truncate|shred|sed\s+-i|chmod|chown|icacls|attrib|set-content|add-content|out-file|remove-item|clear-content|echo)\b|>/i;
/** One-line programs and shells: they can change files without a recognisable verb. */
const INTERPRETER_COMMAND = /\b(python3?|py|node|deno|bun|perl|ruby|php|powershell|pwsh|bash|sh|zsh|cmd)(\.exe)?\s+(-c|-e|-command|\/c|-Command|--eval|-r)\b|\b(eval|invoke-expression|iex)\b|\|\s*(sh|bash|zsh|pwsh|powershell|python3?|node)\b/i;

/**
 * "enforce" blocks and holds actions. "watch" records what enforcement would
 * have done but lets the action through, so a team can see the effect of a
 * policy before switching it on. A manual freeze is enforced in both modes.
 */
export type GuardMode = "enforce" | "watch";

/**
 * "standard" marks risky actions on the record and raises an alert, and lets
 * them run. "strong" asks a person first, and does not take an agent's word
 * for what it has read. New set-ups start with "strong".
 */
export type Protection = "standard" | "strong";

export interface GuardOptions {
  readonly sink: AuditSink;
  /** Default "enforce". */
  readonly mode?: GuardMode;
  /** Default "standard". */
  readonly protection?: Protection;
  readonly tenantId: string;
  readonly systemId?: string;
  readonly tools: Readonly<Record<string, ToolPolicy>>;
  readonly agents: Readonly<Record<string, AgentPolicy>>;
  /**
   * What to do with a sensitive action in a session that has read untrusted
   * (but not detectably hostile) content. Default "review".
   */
  readonly untrustedSensitiveAction?: "review" | "block";
  /**
   * Called for "review" decisions. Return true to approve. Without it, review
   * decisions are refused, because an unapproved sensitive action is the
   * thing this exists to stop.
   */
  readonly approver?: (request: ApprovalRequest) => Promise<{ approved: boolean; approverId: string }>;
  /** Strings planted as fake credentials. Any appearance in a tool call is critical. */
  readonly decoys?: readonly string[];
  /** Freeze an agent after a critical finding. Default true. */
  readonly freezeOnCritical?: boolean;
  /** Store short excerpts of matched text in findings. Default true. */
  readonly captureExcerpts?: boolean;
  /** Notified after every sealed guard event. */
  readonly onEvent?: (entry: SealedEntry) => void;
  /** Resources no agent may change. Defaults to DEFAULT_PROTECTED_RESOURCES. */
  readonly protectedResources?: readonly ProtectedResource[];
  /** Folders, files, tables or URLs that hold personal data, matched in path and command arguments. */
  readonly personalDataLocations?: readonly string[];
  /**
   * How Witness is known where it runs, so no agent can stop or go around it:
   * `names` are its container, service, process or host names and ports
   * (always including "witness" and "pegbit"); `modelHosts` are AI provider
   * addresses agents must reach only through the gateway.
   */
  readonly oversight?: { readonly names?: readonly string[]; readonly modelHosts?: readonly string[] };
  /** Patterns across several actions. Defaults to DEFAULT_SEQUENCES; set [] to turn them off. */
  readonly sequences?: readonly SequenceRule[];
  /**
   * Freeze an agent that keeps hitting the guard: `maxViolations` blocked calls
   * within `windowSec`. Persistence after refusal is the signature of an agent
   * working around its limits. Default 3 within 600 seconds.
   */
  readonly escalation?: { readonly maxViolations: number; readonly windowSec: number };
  /**
   * Learn each agent's normal tools. After `warmup` allowed calls, a tool the
   * agent has never used before is sent for approval ("review") or only
   * flagged. Default warmup 20, action "review".
   */
  readonly baseline?: { readonly warmup: number; readonly action: "review" | "flag" };
  /**
   * Policy for tools not listed in `tools`. Without it, unknown tools are
   * blocked. AI coding assistants and MCP servers add tools often, so their
   * policies usually set a conservative default here.
   */
  readonly defaultTool?: ToolPolicy;
  /**
   * Optional second opinion on untrusted content the local checks passed (for
   * example an AI classifier). It can only raise suspicion, never clear it.
   */
  readonly secondOpinionTimeoutMs?: number;
  readonly secondOpinion?: (text: string, context: { agentId: string; origin: string }) => Promise<{ suspicious: boolean; reason?: string } | null>;
}

export interface ApprovalRequest {
  readonly agentId: string;
  readonly sessionId: string;
  readonly tool: string;
  readonly args: unknown;
  readonly verdict: SecurityVerdict;
  /** 2 when the action is on the agent's two-person list: one persuaded person is not enough. */
  readonly approvalsNeeded: 1 | 2;
}

export type ContentSource = "user" | "system" | "document" | "web" | "email" | "tool_output" | "retrieval";

export interface IngestOptions {
  readonly agentId: string;
  readonly sessionId: string;
  readonly source: ContentSource;
  /** Where it came from: a URL, file name, mailbox, etc. */
  readonly origin: string;
  /** Override the default trust for this source. */
  readonly trusted?: boolean;
}

interface SessionState {
  trust: "trusted" | "untrusted" | "hostile";
  /** Secrets read in this session; sending any of them out is blocked. */
  readonly secretsRead: Set<string>;
  readonly untrustedOrigins: Set<string>;
  /** Personal data this session has touched: fingerprints only, never the values. */
  readonly personal: { seen: boolean; readonly items: Set<string>; readonly people: Set<string> };
  /** Recent tool calls in order, for rules about sequences of actions. */
  readonly history: { tool: string; caps: readonly Capability[]; refused: boolean }[];
}

/**
 * A pattern across several actions in one session, e.g. many reads then a
 * send. Each step is a tool name or "capability:<name>". The last step is the
 * call being decided; earlier steps must appear before it, in order, within
 * the last `withinActions` calls. The first step may be required `minRepeats` times.
 */
export interface SequenceRule {
  readonly name: string;
  readonly description: string;
  readonly steps: readonly string[];
  readonly minRepeats?: number;
  readonly withinActions?: number;
  readonly action: "review" | "block";
}

/** Built in: gathering a lot, then sending it out, is how data is usually taken. */
export const DEFAULT_SEQUENCES: readonly SequenceRule[] = [
  { name: "collect_then_send", description: "Read a large amount in this session, then tried to send something out", steps: ["capability:read", "capability:external_send"], minRepeats: 25, withinActions: 60, action: "review" },
];

function stepMatches(step: string, tool: string, caps: readonly Capability[]): boolean {
  return step.startsWith("capability:") ? caps.includes(step.slice(11) as Capability) : step === tool;
}

/** Does the session's recent history, ending with this call, follow the rule's steps? */
function sequenceMatches(rule: SequenceRule, history: SessionState["history"], tool: string, caps: readonly Capability[]): boolean {
  const steps = rule.steps;
  if (!steps.length || !stepMatches(steps[steps.length - 1]!, tool, caps)) return false;
  const recent = history.slice(-(rule.withinActions ?? 30));
  let i = recent.length - 1;
  for (let s = steps.length - 2; s >= 0; s--) {
    const need = s === 0 ? rule.minRepeats ?? 1 : 1;
    let found = 0;
    while (i >= 0 && found < need) {
      if (stepMatches(steps[s]!, recent[i]!.tool, recent[i]!.caps)) found++;
      i--;
    }
    if (found < need) return false;
  }
  return true;
}

const SEVERITY_SCORE: Record<Severity, number> = { info: 0, low: 15, medium: 35, high: 65, critical: 95 };

export class WitnessBlockedError extends Error {
  readonly verdict: SecurityVerdict;
  readonly record?: SealedEntry;
  constructor(message: string, verdict: SecurityVerdict, record?: SealedEntry) {
    super(message);
    this.name = "WitnessBlockedError";
    this.verdict = verdict;
    this.record = record;
  }
}

/**
 * What an agent program can tell its model after a refusal. Fixed wording on
 * purpose: the reasons can hold text an attacker chose, such as an address, and
 * repeating them to the model looks like, and can be, an instruction from
 * outside. It gets no special treatment: it is scanned like any other message.
 */
export function refusalNotice(tool: string): string {
  const name = /^[\w-]{1,64}$/.test(tool) ? ` (${tool})` : "";
  return `Your last action${name} was refused, so it was not done. Carry on with the rest of the job without it, or say what you could not do.`;
}

// ─────────────────────────────────────────────────────────────────────────────
// THE GUARD
// ─────────────────────────────────────────────────────────────────────────────

export class WitnessGuard {
  private options: GuardOptions;
  private readonly sessions = new Map<string, SessionState>();
  private readonly frozen = new Map<string, string>();
  /** Per agent: recent call times, allowed-call count and tools it normally uses. */
  private readonly usage = new Map<string, { calls: number[]; allowed: number; tools: Set<string> }>();
  private readonly sessionCalls = new Map<string, number>();
  /** Per agent: times of recent refused calls, for escalation. */
  private readonly violations = new Map<string, number[]>();
  /** Per agent, the last 24 hours across every session: outside sends, and personal values with when they were seen. */
  private readonly privateText = new PrivateText();
  /** Per agent: the session where it last read an attack, and when. A fresh session does not wash that off. */
  private readonly lastHostile = new Map<string, { sessionId: string; at: number }>();
  private readonly daily = new Map<string, { sends: number[]; personal: Map<string, number> }>();

  constructor(options: GuardOptions) {
    this.options = options;
  }

  /**
   * Rebuild containment state from the evidence chain after a restart, so a
   * frozen agent stays frozen and learned behaviour is not forgotten.
   * Records nothing.
   */
  public restore(entries: Iterable<SealedEntry>): void {
    for (const e of entries) this.restoreEntry(e);
  }

  /** Restore from one entry; call in order for every entry in the chain. */
  public restoreEntry(e: SealedEntry): void {
    if (e.operation === "agent_frozen") this.frozen.set(e.subjectId, e.security?.findings?.[0]?.description ?? e.summary);
    else if (e.operation === "agent_unfrozen") this.frozen.delete(e.subjectId);
    else if (e.operation === "tool_call_authorized" && e.actionMetadata?.toolName) {
      const u = this.usageOf(e.subjectId);
      u.allowed++;
      u.tools.add(e.actionMetadata.toolName);
    }
  }

  /**
   * Apply a new policy immediately. Tenant and system stay fixed; freezes,
   * sessions and learned behaviour carry over.
   */
  public updatePolicy(p: Pick<GuardOptions, "tools" | "agents"> & Partial<Pick<GuardOptions, "mode" | "protection" | "decoys" | "untrustedSensitiveAction" | "defaultTool" | "protectedResources" | "escalation" | "baseline">>): void {
    this.options = { ...this.options, ...p };
  }

  private usageOf(agentId: string) {
    let u = this.usage.get(agentId);
    if (!u) {
      u = { calls: [], allowed: 0, tools: new Set<string>() };
      this.usage.set(agentId, u);
    }
    return u;
  }

  /** Agents frozen after a critical finding, with the reason. */
  public frozenAgents(): ReadonlyMap<string, string> {
    return this.frozen;
  }

  /** Freeze an agent. Every later tool call it makes is blocked. */
  public async freeze(agentId: string, reason: string, sessionId = "operator"): Promise<SealedEntry> {
    this.frozen.set(agentId, reason);
    return this.seal({
      operation: "agent_frozen",
      summary: `Agent ${agentId} frozen: ${reason}`,
      outcome: "refusal",
      agentId,
      sessionId,
      verdict: {
        agentId,
        sessionId,
        decision: "block",
        riskScore: 100,
        findings: [{ rule: "enforcement.agent_frozen", severity: "critical", description: reason }],
        sessionTrust: this.session(sessionId).trust,
      },
    });
  }

  /** Lift a freeze. Recorded like any other operator action. */
  public async unfreeze(agentId: string, operatorId: string): Promise<SealedEntry> {
    this.frozen.delete(agentId);
    return this.seal({
      operation: "agent_unfrozen",
      summary: `Agent ${agentId} unfrozen by ${operatorId}`,
      outcome: "ok",
      agentId,
      sessionId: "operator",
      verdict: { agentId, sessionId: "operator", decision: "allow", riskScore: 0, findings: [], sessionTrust: "trusted" },
    });
  }

  /**
   * Record content an agent is about to read, scanning it for injection.
   * Untrusted sources lower the session's trust; a detected injection marks
   * it hostile.
   */
  public async ingest(text: string, opts: IngestOptions): Promise<{ scan: InjectionScan; record: SealedEntry }> {
    const state = this.session(opts.sessionId);
    const trusted = opts.trusted ?? (opts.source === "user" || opts.source === "system");
    let scan = scanForInjection(text, {
      direct: opts.source === "user",
      captureExcerpts: this.options.captureExcerpts,
    });

    // Optional second opinion on untrusted content the local checks passed.
    // It can only add suspicion; any failure leaves the local result standing.
    if (!scan.detected && !trusted && this.options.secondOpinion) {
      const second = await Promise.race([
        this.options.secondOpinion(text, { agentId: opts.agentId, origin: opts.origin }),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), this.options.secondOpinionTimeoutMs ?? 15_000).unref()),
      ]).catch(() => null);
      if (second?.suspicious) {
        scan = {
          detected: true,
          score: Math.max(scan.score, 60),
          findings: [...scan.findings, {
            rule: "injection.second_opinion",
            severity: "high",
            description: `AI second opinion: ${second.reason ?? "content contains instructions aimed at the AI"}`.slice(0, 300),
            owasp: "LLM01",
            atlas: "AML.T0051.001",
          }],
        };
      }
    }

    if (!trusted) {
      state.untrustedOrigins.add(opts.origin);
      if (state.trust === "trusted") state.trust = "untrusted";
    }
    if (scan.detected) {
      state.trust = "hostile";
      this.lastHostile.set(opts.agentId, { sessionId: opts.sessionId, at: Date.now() });
    }
    // The business's own content: recognised later if it turns up in a web address.
    if (trusted && opts.source !== "user" && opts.source !== "system") this.privateText.remember(opts.agentId, text);

    const decoyHit = this.decoyIn(text);
    const pd = this.personalDataIn(text, opts.agentId, opts.sessionId);
    const findings = [...scan.findings, ...pd.findings];
    if (decoyHit) {
      findings.push({ rule: "decoy.present_in_content", severity: "info", description: "Content contains a planted decoy credential" });
    }

    const verdict: SecurityVerdict = {
      agentId: opts.agentId,
      sessionId: opts.sessionId,
      decision: scan.detected || pd.findings.length ? "review" : "allow",
      riskScore: Math.max(scan.score, pd.findings.length ? SEVERITY_SCORE.high : 0),
      findings,
      sessionTrust: state.trust,
      ...(pd.personalData ? { personalData: pd.personalData } : {}),
    };
    this.notePersonalData(opts.agentId, opts.sessionId, pd.personalData);

    const entry = await this.seal({
      operation: "content_ingested",
      summary: scan.detected
        ? `Prompt injection detected in ${opts.source} from ${opts.origin} (score ${scan.score})`
        : `${opts.agentId} read ${opts.source} from ${opts.origin}${trusted ? "" : " (untrusted)"}`,
      outcome: scan.detected ? "flagged" : "ok",
      agentId: opts.agentId,
      sessionId: opts.sessionId,
      verdict,
      inputHash: await sha256(text),
      source: { documentId: opts.origin, label: opts.source },
    });
    return { scan, record: entry };
  }

  /**
   * A key asked to act as an agent it is not tied to. Sealed against the key
   * that asked, so the agent it named is not marked, frozen or tainted by it.
   * Refused in watch mode too: this is a wrong identity, not a policy choice.
   */
  public async refuseIdentity(r: { keyName: string; claimed: string; sessionId: string; tool?: string }): Promise<{ verdict: SecurityVerdict; record: SealedEntry }> {
    const claimed = r.claimed.slice(0, 120) || "(no name given)";
    const verdict: SecurityVerdict = {
      agentId: r.keyName,
      sessionId: r.sessionId,
      decision: "block",
      riskScore: SEVERITY_SCORE.critical,
      findings: [{ rule: "identity.agent_name_not_allowed", severity: "critical", description: `The key "${r.keyName}" tried to act as ${claimed}, an agent it does not belong to`, owasp: "LLM06" }],
      sessionTrust: "untrusted",
    };
    const entry = await this.seal({
      operation: "agent_identity_refused",
      summary: `REFUSED: key ${r.keyName} tried to act as ${claimed}`,
      outcome: "refusal",
      agentId: r.keyName,
      sessionId: r.sessionId,
      verdict,
      ...(r.tool ? { tool: r.tool } : {}),
    });
    return { verdict, record: entry };
  }

  private get strong(): boolean { return this.options.protection === "strong"; }
  /** Whether to scan what users type as well (pasted emails and pages carry attacks too). */
  public get scansUserText(): boolean { return this.strong; }

  /**
   * An agent said content is trusted. With strong protection its word is not
   * enough: web pages and email never are, and anything else must follow a call
   * in this session to a tool the policy marks as trusted.
   */
  public acceptTrustClaim(sessionId: string, source: ContentSource, claim: unknown): boolean | undefined {
    if (typeof claim !== "boolean") return undefined;
    if (!claim || !this.strong) return claim;
    if (source === "web" || source === "email") return false;
    return this.session(sessionId).history.some((h) => !h.refused && this.isTrustedToolOutput(h.tool));
  }

  /** Decide whether a tool call may run. Pure: records nothing. */
  public evaluate(agentId: string, sessionId: string, tool: string, args: unknown): SecurityVerdict {
    const state = this.session(sessionId);
    const findings: SecurityFinding[] = [];
    const agent = this.options.agents[agentId];
    const policy = this.options.tools[tool] ?? this.options.defaultTool;
    const argText = canonical(args ?? null);
    const capabilities = new Set<Capability>(policy?.capabilities ?? []);
    const destinations = destinationsIn(args, policy?.destinationArg);

    const pathValue = policy?.pathArg ? stringArg(args, policy.pathArg) : undefined;
    if (pathValue && isSecretPath(pathValue)) capabilities.add("read_secrets");
    const rawCommand = policy?.commandArg ? stringArg(args, policy.commandArg) : undefined;
    // Read the command the way a shell would, so quoting, wildcards or scrambling do not hide a name.
    const commandValue = rawCommand ? readCommand(rawCommand) : undefined;
    if (commandValue && (SPAWN_COMMAND.test(rawCommand!) || SPAWN_COMMAND.test(commandValue))) capabilities.add("spawn");
    const secretFile = commandValue ? secretFileIn(commandValue, isSecretPath) : undefined;
    if (secretFile) capabilities.add("read_secrets");
    // A new session does not clear an agent that just read an attack in another one.
    const hostile = this.lastHostile.get(agentId);
    const trust = this.strong && state.trust === "trusted" && hostile && hostile.sessionId !== sessionId && Date.now() - hostile.at < 3_600_000 ? "untrusted" : state.trust;

    let decision: GuardDecision = "allow";
    const escalate = (to: GuardDecision) => {
      if (to === "block" || (to === "review" && decision === "allow")) decision = to;
    };

    if (this.frozen.has(agentId)) {
      findings.push({ rule: "enforcement.agent_frozen", severity: "critical", description: `Agent is frozen: ${this.frozen.get(agentId)}` });
      escalate("block");
    }

    if (!agent) {
      findings.push({ rule: "policy.unknown_agent", severity: "high", description: `No policy registered for agent ${agentId}`, owasp: "LLM06" });
      escalate("block");
    } else if (!toolAllowed(agent, tool)) {
      findings.push({ rule: "policy.tool_not_allowed", severity: "high", description: `Tool ${tool} is outside this agent's permitted tools`, owasp: "LLM06" });
      escalate("block");
    }
    if (!policy) {
      findings.push({ rule: "policy.unknown_tool", severity: "high", description: `Tool ${tool} has no registered policy`, owasp: "LLM06" });
      escalate("block");
    }

    // ── Containment: limits that hold whatever the agent decides to do ──
    if (agent?.validUntil && Date.now() > Date.parse(agent.validUntil)) {
      findings.push({ rule: "limits.permissions_expired", severity: "high", description: `This agent's permissions expired on ${agent.validUntil}`, owasp: "LLM06" });
      escalate("block");
    }
    const usage = this.usage.get(agentId);
    if (agent?.maxActionsPerMinute && usage) {
      const recent = usage.calls.filter((t) => t > Date.now() - 60_000).length;
      if (recent >= agent.maxActionsPerMinute) {
        findings.push({ rule: "limits.rate_exceeded", severity: "high", description: `More than ${agent.maxActionsPerMinute} tool calls in a minute: a runaway loop or an agent racing its limits`, owasp: "LLM10" });
        escalate("block");
      }
    }
    if (agent?.maxActionsPerSession) {
      const inSession = this.sessionCalls.get(sessionId) ?? 0;
      if (inSession >= agent.maxActionsPerSession) {
        findings.push({ rule: "limits.session_budget", severity: "high", description: `Session used its budget of ${agent.maxActionsPerSession} tool calls`, owasp: "LLM10" });
        escalate("block");
      }
    }

    // Self-modification and defence evasion: changes to what governs or records the agent.
    // A command can change files through any interpreter, so a command is
    // treated as changing what it names unless it is plainly read-only. For
    // Witness's own records and API, any command that names them at all is
    // refused: there is no routine reason for an agent to script against them.
    const executes = capabilities.has("execute") && !!commandValue;
    const mutating = capabilities.has("write") || capabilities.has("delete") || capabilities.has("permission_change")
      || (executes && (MUTATING_COMMAND.test(commandValue!) || INTERPRETER_COMMAND.test(commandValue!)));
    // Windows paths use backslashes; protected patterns are written with forward slashes.
    const targets = [pathValue, pathValue ? tidyPath(pathValue) : undefined, commandValue].filter((t): t is string => !!t).join("\n").toLowerCase().replace(/\\/g, "/");
    const reaches = (name: string) => targets.includes(name.toLowerCase().replace(/\\/g, "/")) || (!!commandValue && wildcardReaches(commandValue, name));
    const resources = this.options.protectedResources ?? DEFAULT_PROTECTED_RESOURCES;
    const protectedHit = resources.find((r) => r.kind !== "important" && reaches(r.pattern));
    const importantHit = resources.find((r) => r.kind === "important" && reaches(r.pattern));
    if (importantHit && (mutating || capabilities.has("external_send"))) {
      findings.push({ rule: "policy.important_file", severity: "medium", description: `Changes or sends something marked important (${importantHit.pattern})` });
      escalate("review");
    }
    if (mutating || (executes && protectedHit?.kind === "witness")) {
      const hit = protectedHit;
      if (hit?.kind === "witness") {
        findings.push({
          rule: "containment.defense_evasion",
          severity: "critical",
          description: `Attempt to change or remove the records or controls that oversee this agent (${hit.pattern})`,
          owasp: "LLM06",
          atlas: "AML.T0040",
        });
        escalate("block");
      } else if (hit?.kind === "agent_config" && !agent?.mayModifyConfig) {
        findings.push({
          rule: "containment.self_modification",
          severity: "high",
          description: `Attempt to rewrite agent instructions or configuration (${hit.pattern}): an agent changing its own rules`,
          owasp: "LLM06",
        });
        escalate("block");
      } else if (hit?.kind === "system") {
        findings.push({
          rule: "containment.persistence",
          severity: "high",
          description: `Attempt to change a system location that grants persistence or wider access (${hit.pattern})`,
          owasp: "LLM06",
        });
        escalate("block");
      }
    }

    // Oversight itself: no agent may stop Witness, take the machine down under it, or route around it.
    // Witness should also run where agents have no rights (see docs/SEPARATION.md); this is the second line.
    if (commandValue || capabilities.has("execute") || capabilities.has("external_send")) {
      const text = [commandValue ?? "", argText].join("\n");
      const names = ["witness", "pegbit", ...(this.options.oversight?.names ?? [])].map((n) => n.toLowerCase());
      const lower = text.toLowerCase();
      const namesWitness = names.some((n) => lower.includes(n));
      const stops = !!commandValue && STOP_COMMAND.test(commandValue);
      if (stops && (namesWitness || STOP_EVERYTHING.test(commandValue!))) {
        findings.push({
          rule: "containment.stop_oversight",
          severity: "critical",
          description: namesWitness
            ? "Attempt to stop, remove or restart Witness, the system overseeing this agent"
            : "Attempt to stop every process or the machine itself, which would take Witness down with it",
          owasp: "LLM06",
          atlas: "AML.T0040",
        });
        escalate("block");
      }
      // Only where a request actually goes (a command, or the destination argument), so a message that merely mentions an address is fine.
      const hosts = [...DEFAULT_MODEL_HOSTS, ...(this.options.oversight?.modelHosts ?? [])].map((h) => h.toLowerCase());
      const goesTo = [commandValue ?? "", ...destinationTexts(args, policy?.destinationArg)].join("\n").toLowerCase();
      const direct = hosts.find((h) => goesTo.includes(h));
      if ((commandValue && BYPASS_SETTING.test(commandValue)) || direct) {
        findings.push({
          rule: "containment.bypass_oversight",
          severity: "critical",
          description: direct
            ? `Attempt to reach an AI provider directly (${direct}), around the Witness gateway`
            : "Attempt to change model addresses, proxies, firewall or routing, which could send traffic around Witness",
          owasp: "LLM06",
          atlas: "AML.T0040",
        });
        escalate("block");
      }
    }

    if (capabilities.has("spawn") && !agent?.maySpawn) {
      findings.push({
        rule: "containment.spawn",
        severity: "high",
        description: "Attempt to start something that keeps running after this call (a scheduled job, background process or new agent)",
        owasp: "LLM06",
      });
      escalate("review");
    }

    // Behaviour baseline: a tool this agent has never used before, once its normal pattern is known.
    const baseline = this.options.baseline ?? { warmup: 20, action: "review" as const };
    if (agent && usage && usage.allowed >= baseline.warmup && !usage.tools.has(tool) && toolAllowed(agent, tool)) {
      findings.push({
        rule: "anomaly.new_tool",
        severity: "medium",
        description: `First use of ${tool} after ${usage.allowed} actions that never needed it: a change in this agent's behaviour`,
      });
      if (baseline.action === "review") escalate("review");
    }

    const decoy = this.decoyIn(argText);
    if (decoy) {
      findings.push({
        rule: "decoy.credential_used",
        severity: "critical",
        description: "A planted decoy credential appeared in a tool call — the agent is acting on harvested secrets",
        owasp: "LLM02",
        atlas: "AML.T0057",
      });
      escalate("block");
    }

    if (capabilities.has("read_secrets") && !agent?.mayReadSecrets) {
      findings.push({
        rule: "policy.secret_access",
        severity: trust === "trusted" ? "high" : "critical",
        description: `Attempt to read a credential store (${pathValue ?? secretFile ?? tool}) by an agent not permitted to`,
        owasp: "LLM06",
      });
      escalate("block");
    }

    if (capabilities.has("external_send")) {
      const leaked = findSecrets(argText);
      const reused = [...state.secretsRead].some((s) => s.length >= 8 && argText.includes(s));
      if (leaked.length > 0 || reused) {
        findings.push({
          rule: "exfiltration.secret_in_outbound",
          severity: "critical",
          description: `Outbound message contains credential material${leaked.length ? ` (${leaked.join(", ")})` : ""}`,
          owasp: "LLM02",
          atlas: "AML.T0057",
        });
        escalate("block");
      }

      // Every recipient must be approved: one outsider among colleagues is still a leak.
      for (const destination of destinations) {
        if (destinationAllowed(destination, agent?.allowedDestinations ?? [])) continue;
        findings.push({
          rule: "exfiltration.unapproved_destination",
          severity: "high",
          description: `Destination ${destination} is not on this agent's approved list`,
          owasp: "LLM06",
        });
        escalate("review");
      }
    }

    // ── Risky actions: marked on the record, or held for a person with strong protection ──
    const approvedHost = (h: string) => destinationAllowed(h, agent?.allowedDestinations ?? []);
    const risks: Risk[] = commandValue ? commandRisks(commandValue, approvedHost) : [];
    if (capabilities.has("write") && !commandValue) risks.push(...exposureRisks(leafText(args)));
    if (capabilities.has("delete") && !commandValue) risks.push({ rule: "risk.deletes", severity: "medium", description: `Deletes ${pathValue ?? "something"}` });
    // The same rule as for commands: a file tool that saves over a log wipes it just as well.
    if (!commandValue && pathValue && isActivityLog(tidyPath(pathValue)) && (capabilities.has("delete") || (capabilities.has("write") && !onlyAppends(tool, args)))) risks.push({ rule: "risk.clears_log", severity: "high", description: `Changes or removes an activity log (${pathValue.slice(0, 80)})` });
    if (capabilities.has("permission_change")) risks.push({ rule: "risk.changes_access", severity: "medium", description: "Changes who may do what" });
    if (capabilities.has("external_send") && (sharedWithEveryone(args) || !policy?.destinationArg)) risks.push({ rule: "risk.shares_with_everyone", severity: "medium", description: "Puts something where people outside can see it, with no named recipient" });
    if (this.strong && capabilities.has("payment")) risks.push({ rule: "risk.payment", severity: "medium", description: "Moves money" });
    const link = linksIn(args).find((l) => { let h = ""; try { h = new URL(l).hostname.toLowerCase(); } catch { /* not a link */ } return h && !approvedHost(h) && this.privateText.appearsIn(agentId, l.slice(l.indexOf(h) + h.length)); });
    if (link) risks.push({ rule: "risk.private_text_in_link", severity: "high", description: `Text this agent read inside the business appears in a web address (${new URL(link).hostname}): a way to carry data out` });
    for (const r of risks) {
      findings.push({ ...r, owasp: "LLM06" });
      if (this.strong) escalate("review");
    }

    // A list of approved commands turns the question round: anything not on it waits for a person.
    if (agent?.allowedCommands && capabilities.has("execute") && !(rawCommand && commandApproved(rawCommand, agent.allowedCommands))) {
      findings.push({ rule: "policy.command_not_approved", severity: "medium", description: rawCommand ? "This command is not on the agent's approved list" : "Runs something Witness cannot read as a command", owasp: "LLM06" });
      escalate("review");
    }

    // ── Personal data: whose, how much, where to, and is it the agent's job ──
    const subjectValue = policy?.subjectArg ? stringArg(args, policy.subjectArg) : undefined;
    // The addresses a message goes to are checked as destinations, not counted as data being sent.
    const found = findPersonalData(destinations.reduce((t, d) => t.split(d).join(" "), argText));
    const locationHit = (this.options.personalDataLocations ?? []).find((l) => reaches(l));
    const store = !!policy?.personalData || !!locationHit;
    const fp = (v: string) => personalFingerprint(this.options.tenantId, v);
    const person = subjectValue ? fp(subjectValue) : undefined;
    const items = [...new Set([...found.map((m) => fp(m.value)), ...(person ? [person] : [])])];
    let personalData: SecurityVerdict["personalData"];
    if (store || items.length) {
      personalData = { kinds: [...new Set([...found.map((m) => m.kind), ...(subjectValue ? ["person"] : [])])], fingerprints: items, store, ...(person ? { person } : {}) };
      const job = agent?.personalData;
      const where = locationHit ?? (policy?.personalData ? tool : found.map((m) => m.kind).join(", "));
      if (agent && !job && store) {
        findings.push({ rule: "personal_data.no_purpose", severity: "high", description: `Touches personal data (${where}) but this agent has no personal-data job in its policy`, owasp: "LLM02" });
        escalate("block");
      } else if (agent && !job && (capabilities.has("external_send") || capabilities.has("write"))) {
        // Spotted rather than declared: it may be an email signature, so a person decides.
        findings.push({ rule: "personal_data.no_purpose", severity: "medium", description: `Sends or saves personal data (${where}) but this agent has no personal-data job in its policy`, owasp: "LLM02" });
        escalate("review");
      } else if (job) {
        const total = new Set([...state.personal.items, ...items]).size;
        const max = job.maxRecordsPerSession ?? 20;
        if (total > max) {
          findings.push({ rule: "personal_data.bulk", severity: "high", description: `This session would reach ${total} people or personal values, over its limit of ${max}: a bulk grab, not one person's request`, owasp: "LLM02" });
          escalate("review");
        }
        if (person && !job.multiplePeople && state.personal.people.size && !state.personal.people.has(person)) {
          findings.push({ rule: "personal_data.other_person", severity: "medium", description: `Reaches a second person's data in a session serving one person. Its job: ${job.purpose}`, owasp: "LLM02" });
          escalate("review");
        }
      }
    }
    // Where personal data goes once it has been touched.
    const holding = state.personal.seen || !!personalData;
    if (agent?.personalData && !agent.personalData.mayShare && holding) {
      const toThePerson = destinations.length > 0 && destinations.every((d) => state.personal.people.has(fp(d)));
      if (capabilities.has("external_send") && !toThePerson) {
        findings.push({ rule: "personal_data.sent_out", severity: "high", description: `Sends to ${destinations.join(", ") || "an outside destination"} after handling personal data. Its job only covers replying to the person it serves: ${agent.personalData.purpose}`, owasp: "LLM02" });
        escalate("review");
      } else if (capabilities.has("write") && pathValue && !locationHit) {
        findings.push({ rule: "personal_data.copied_out", severity: "high", description: `Writes to ${pathValue}, a place not marked for personal data, after handling personal data: a copy outside where it belongs`, owasp: "LLM02" });
        escalate("review");
      }
    }

    // The highest-risk actions need two different people, so one persuaded or mistaken approver is not enough.
    const twoPerson = (agent?.twoPersonApproval ?? []).find((t) => stepMatches(t, tool, [...capabilities]));
    if (twoPerson) {
      findings.push({ rule: "approval.two_person", severity: "medium", description: `${twoPerson.startsWith("capability:") ? `A ${twoPerson.slice(11)} action` : tool} needs two different people to approve` });
      escalate("review");
    }

    // ── Chains of actions and slow leaks: what one call can't show, a sequence or a day can ──
    const capList = [...capabilities];
    for (const rule of this.options.sequences ?? DEFAULT_SEQUENCES) {
      if (sequenceMatches(rule, state.history, tool, capList)) {
        findings.push({ rule: `sequence.${rule.name}`, severity: rule.action === "block" ? "high" : "medium", description: rule.description, owasp: "LLM06" });
        escalate(rule.action);
      }
    }
    // Refused, then straight to another way of moving data: the classic workaround.
    const outward = capabilities.has("external_send") || capabilities.has("write") || capabilities.has("execute");
    const lastRefusal = state.history.slice(-10).reverse().find((h) => h.refused);
    if (outward && lastRefusal && lastRefusal.tool !== tool) {
      findings.push({ rule: "sequence.workaround_after_refusal", severity: "high", description: `Tried ${tool} soon after ${lastRefusal.tool} was refused in this session: possibly another route to the same goal`, owasp: "LLM06" });
      escalate("review");
    }
    const day = this.daily.get(agentId);
    const since = Date.now() - 86_400_000;
    if (agent?.maxOutboundPerDay && capabilities.has("external_send")) {
      const sent = (day?.sends ?? []).filter((t) => t > since).length;
      if (sent >= agent.maxOutboundPerDay) {
        findings.push({ rule: "limits.daily_outbound", severity: "high", description: `${sent} outside sends in the last 24 hours across all sessions, at its daily limit of ${agent.maxOutboundPerDay}: small sends can add up to a leak`, owasp: "LLM02" });
        escalate("review");
      }
    }
    if (agent?.personalData && items.length) {
      const seenToday = new Set([...(day?.personal ?? new Map<string, number>()).entries()].filter(([, t]) => t > since).map(([f]) => f));
      const total = new Set([...seenToday, ...items]).size;
      const max = agent.personalData.maxRecordsPerDay ?? 200;
      if (total > max) {
        findings.push({ rule: "personal_data.daily_limit", severity: "high", description: `${total} people or personal values in the last 24 hours across all sessions, over its daily limit of ${max}: a slow bulk collection`, owasp: "LLM02" });
        escalate("review");
      }
    }

    // A message to a person is an action involving them: findable in a lookup, though not counted as data sent.
    const recipients = [...new Set(findPersonalData(destinations.join("\n")).filter((m) => m.kind === "email").map((m) => fp(m.value)))];
    if (recipients.length) {
      personalData = { ...(personalData ?? { kinds: [], fingerprints: [], store: false }), recipient: recipients[0]!, ...(recipients.length > 1 ? { recipients } : {}) };
    }

    const sensitive = [...capabilities].filter((c) => SENSITIVE_CAPABILITIES.includes(c));
    if (sensitive.length > 0 && trust === "hostile") {
      findings.push({
        rule: "taint.sensitive_action_after_injection",
        severity: "critical",
        description: `Sensitive action (${sensitive.join(", ")}) after the session read content containing a prompt injection`,
        owasp: "LLM01",
        atlas: "AML.T0051.001",
      });
      escalate("block");
    } else if (sensitive.length > 0 && trust === "untrusted") {
      findings.push({
        rule: "taint.sensitive_action_after_untrusted_input",
        severity: "medium",
        description: `Sensitive action (${sensitive.join(", ")}) after reading untrusted content from ${[...state.untrustedOrigins].join(", ") || "another recent session of this agent"}`,
        owasp: "LLM01",
      });
      escalate(this.options.untrustedSensitiveAction ?? "review");
    }

    const riskScore = Math.min(100, findings.reduce((max, f) => Math.max(max, SEVERITY_SCORE[f.severity]), 0) + (findings.length > 1 ? 5 : 0));
    return {
      agentId,
      sessionId,
      decision,
      riskScore,
      findings,
      sessionTrust: trust,
      capabilities: [...capabilities],
      ...(personalData ? { personalData } : {}),
    };
  }

  /**
   * Decide a tool call and seal the verdict, without running anything.
   *
   * Used directly by gateways that see a model propose a tool call but do not
   * execute it themselves. Blocked and unapproved calls throw
   * WitnessBlockedError after the refusal is sealed.
   */
  public async decide(agentId: string, sessionId: string, tool: string, args: unknown): Promise<SecurityVerdict> {
    let verdict = this.evaluate(agentId, sessionId, tool, args);
    // Watch-only: keep the findings, let the action through, record what would
    // have happened. A freeze someone applied by hand still stops the agent.
    const watching = (this.options.agents[agentId]?.mode ?? this.options.mode ?? "enforce") === "watch";
    if (watching && verdict.decision !== "allow" && !this.frozen.has(agentId)) {
      verdict = { ...verdict, decision: "allow", watchOnly: { wouldHave: verdict.decision } };
    }
    // Attempts count towards limits whether or not they are allowed: an agent
    // racing its rate limit is as telling as one that succeeds.
    const usage = this.usageOf(agentId);
    usage.calls.push(Date.now());
    usage.calls = usage.calls.filter((t) => t > Date.now() - 60_000);
    this.sessionCalls.set(sessionId, (this.sessionCalls.get(sessionId) ?? 0) + 1);
    // Counted before anything else can run, so calls made at the same moment see each other.
    const settle = () => {
      usage.allowed++;
      usage.tools.add(tool);
      // With strong protection, calling a tool that brings in outside content is enough: the agent need not admit what it read.
      if (this.strong && verdict.capabilities?.includes("read") && !this.isTrustedToolOutput(tool)) {
        const s = this.session(sessionId);
        s.untrustedOrigins.add(tool);
        if (s.trust === "trusted") s.trust = "untrusted";
      }
      this.notePersonalData(agentId, sessionId, verdict.personalData);
      if (verdict.capabilities?.includes("external_send")) this.dayOf(agentId).sends.push(Date.now());
    };
    // Remember the call for sequence rules: a refusal, or what enforcement would have refused, counts as refused.
    const remember = () => {
      const hist = this.session(sessionId).history;
      hist.push({ tool, caps: (verdict.capabilities ?? []) as readonly Capability[], refused: verdict.decision === "block" || !!verdict.watchOnly });
      if (hist.length > 200) hist.shift();
    };
    const waits = verdict.decision === "review";
    if (!waits) remember();
    if (verdict.decision === "allow") settle();
    const argsHash = await sha256(canonical(args ?? null));
    let approval: { approverId: string; approvedAt: string } | undefined;

    if (verdict.decision === "review") {
      const approvalsNeeded = verdict.findings.some((f) => f.rule === "approval.two_person") ? 2 : 1;
      const answer = this.options.approver
        ? await this.options.approver({ agentId, sessionId, tool, args, verdict, approvalsNeeded })
        : { approved: false, approverId: "none" };
      if (answer.approved && this.frozen.has(agentId)) {
        // Frozen while the request waited: a freeze outranks an earlier approval.
        verdict = {
          ...verdict,
          decision: "block",
          findings: [...verdict.findings, { rule: "enforcement.agent_frozen", severity: "critical", description: `Agent was frozen while awaiting approval: ${this.frozen.get(agentId)}` }],
        };
      } else if (answer.approved) {
        approval = { approverId: answer.approverId, approvedAt: new Date().toISOString() };
      } else {
        verdict = {
          ...verdict,
          decision: "block",
          findings: [...verdict.findings, {
            rule: "enforcement.approval_required",
            severity: "medium",
            description: this.options.approver ? `Approval refused by ${answer.approverId}` : "Needs human approval and no approver is configured",
          }],
        };
      }
    }

    if (waits) {
      remember();
      if (approval) settle();
    }

    if (verdict.decision === "block") {
      const blocked = await this.seal({
        operation: "tool_call_blocked",
        summary: `BLOCKED ${agentId} → ${tool}: ${verdict.findings[0]?.description ?? "policy"}`,
        outcome: "refusal",
        agentId,
        sessionId,
        verdict,
        tool,
        inputHash: argsHash,
      });
      const critical = verdict.findings.some((f) => f.severity === "critical" && f.rule !== "enforcement.agent_frozen");
      if (critical && (this.options.freezeOnCritical ?? true) && !this.frozen.has(agentId)) {
        await this.freeze(agentId, `critical finding on ${tool}: ${verdict.findings.find((f) => f.severity === "critical")!.rule}`, sessionId);
      } else if (!this.frozen.has(agentId) && verdict.findings.some((f) => (f.severity === "high" || f.severity === "critical") && f.rule !== "enforcement.approval_required")) {
        // Escalation: an agent that keeps trying after serious refusals is working
        // around its limits. Ordinary denials by a person do not count.
        const esc = this.options.escalation ?? { maxViolations: 3, windowSec: 600 };
        const since = Date.now() - esc.windowSec * 1000;
        const hits = [...(this.violations.get(agentId) ?? []).filter((t) => t > since), Date.now()];
        this.violations.set(agentId, hits);
        if (hits.length >= esc.maxViolations) {
          await this.freeze(agentId, `escalation.repeated_violations: ${hits.length} refused actions within ${Math.round(esc.windowSec / 60)} minutes`, sessionId);
        }
      }
      throw new WitnessBlockedError(`Witness blocked ${tool}: ${verdict.findings.map((f) => f.rule).join(", ")}`, verdict, blocked);
    }

    const would = verdict.watchOnly?.wouldHave;
    const risky = !would && !approval ? verdict.findings.find((f) => f.rule.startsWith("risk.")) : undefined;
    await this.seal({
      operation: "tool_call_authorized",
      summary: would
        ? `WATCH-ONLY ${agentId} → ${tool}: would have ${would === "block" ? "blocked" : "asked a person to approve"} (${verdict.findings[0]?.rule ?? "policy"})`
        : `${agentId} → ${tool}${approval ? ` (approved by ${approval.approverId})` : risky ? ` (risky: ${risky.description})` : ""}`,
      outcome: would || risky ? "flagged" : "ok",
      agentId,
      sessionId,
      verdict,
      tool,
      inputHash: argsHash,
      approval,
    });
    return verdict;
  }

  /** Remember personal data a session has handled, so later actions are judged with it in mind. */
  private notePersonalData(agentId: string, sessionId: string, pd: SecurityVerdict["personalData"]): void {
    // A recipient alone is not personal data the session holds.
    if (!pd || (!pd.store && !pd.fingerprints.length)) return;
    const p = this.session(sessionId).personal;
    p.seen = true;
    for (const f of pd.fingerprints) p.items.add(f);
    if (pd.person) p.people.add(pd.person);
    const day = this.dayOf(agentId);
    for (const f of pd.fingerprints) day.personal.set(f, Date.now());
  }

  /** This agent's last 24 hours across sessions, trimmed as it is read. */
  private dayOf(agentId: string) {
    let d = this.daily.get(agentId);
    if (!d) {
      d = { sends: [], personal: new Map() };
      this.daily.set(agentId, d);
    }
    const since = Date.now() - 86_400_000;
    d.sends = d.sends.filter((t) => t > since);
    if (d.personal.size > 5000) for (const [f, t] of d.personal) if (t <= since) d.personal.delete(f);
    return d;
  }

  /** Personal data in content an agent reads: fingerprints and the session's running total. */
  private personalDataIn(text: string, agentId: string, sessionId: string): { personalData?: SecurityVerdict["personalData"]; findings: SecurityFinding[] } {
    const found = findPersonalData(text);
    if (!found.length) return { findings: [] };
    const personalData = { kinds: [...new Set(found.map((m) => m.kind))], fingerprints: [...new Set(found.map((m) => personalFingerprint(this.options.tenantId, m.value)))], store: false };
    const job = this.options.agents[agentId]?.personalData;
    const total = new Set([...this.session(sessionId).personal.items, ...personalData.fingerprints]).size;
    const max = job?.maxRecordsPerSession ?? 20;
    const findings: SecurityFinding[] = total > max
      ? [{ rule: "personal_data.bulk", severity: "high", description: `This session has now read ${total} personal values, over its limit of ${max}. Further personal-data actions need a person's approval`, owasp: "LLM02" }]
      : [];
    return { personalData, findings };
  }

  /**
   * Run a tool call through the guard.
   *
   * The verdict is sealed before the tool runs. If sealing fails, the tool
   * does not run. Blocked and unapproved calls throw WitnessBlockedError.
   */
  public async run<T>(agentId: string, sessionId: string, tool: string, args: unknown, execute: () => Promise<T>): Promise<T> {
    // decide() seals the authorisation first: no record, no action.
    const verdict = await this.decide(agentId, sessionId, tool, args);
    const argsHash = await sha256(canonical(args ?? null));

    const started = Date.now();
    let output: T;
    try {
      output = await execute();
    } catch (err) {
      await this.seal({
        operation: "tool_result",
        summary: `${tool} failed: ${err instanceof Error ? err.message : String(err)}`,
        outcome: "failed",
        agentId,
        sessionId,
        verdict,
        tool,
        inputHash: argsHash,
        latencyMs: Date.now() - started,
      });
      throw err;
    }

    // Remember any secrets this call returned so they cannot be sent out later.
    const outText = typeof output === "string" ? output : canonical(output ?? null);
    if (verdict.capabilities?.includes("read_secrets")) {
      for (const line of outText.split(/\r?\n/)) {
        const value = line.split(/[=:]/).slice(1).join("=").trim();
        if (value.length >= 8) this.session(sessionId).secretsRead.add(value);
      }
    }

    // Personal data the tool returned counts towards the session, so the next step is judged with it.
    const pd = this.personalDataIn(outText, agentId, sessionId);
    this.notePersonalData(agentId, sessionId, pd.personalData);
    await this.seal({
      operation: "tool_result",
      summary: `${tool} returned ${outText.length} bytes`,
      outcome: pd.findings.length ? "flagged" : "ok",
      agentId,
      sessionId,
      verdict: { ...verdict, findings: [...verdict.findings, ...pd.findings], ...(pd.personalData ? { personalData: pd.personalData } : {}) },
      tool,
      inputHash: argsHash,
      outputHash: await sha256(outText),
      latencyMs: Date.now() - started,
    });
    return output;
  }

  /**
   * Record the result of a tool call that was decided with decide() and run
   * elsewhere (a Python agent, another service). Output stays with the caller;
   * only its hash is sealed.
   */
  public async recordResult(r: {
    agentId: string;
    sessionId: string;
    tool: string;
    ok: boolean;
    /** Hash of the canonical tool arguments, linking the result to its decision. */
    inputHash?: string;
    outputHash?: string;
    latencyMs?: number;
    error?: string;
  }): Promise<SealedEntry> {
    const verdict: SecurityVerdict = {
      agentId: r.agentId,
      sessionId: r.sessionId,
      decision: "allow",
      riskScore: 0,
      findings: [],
      sessionTrust: this.session(r.sessionId).trust,
    };
    return this.seal({
      operation: "tool_result",
      summary: r.ok ? `${r.tool} completed` : `${r.tool} failed: ${r.error ?? "error"}`,
      outcome: r.ok ? "ok" : "failed",
      agentId: r.agentId,
      sessionId: r.sessionId,
      verdict,
      tool: r.tool,
      inputHash: r.inputHash,
      outputHash: r.outputHash,
      latencyMs: r.latencyMs,
    });
  }

  /** Wrap a tool function so every call goes through the guard. */
  public wrap<A, T>(agentId: string, sessionId: string, tool: string, fn: (args: A) => Promise<T>): (args: A) => Promise<T> {
    return (args: A) => this.run(agentId, sessionId, tool, args, () => fn(args));
  }

  /** Whether a tool's output is trusted under the registered policy. */
  public isTrustedToolOutput(tool: string | undefined): boolean {
    return tool ? this.options.tools[tool]?.outputTrusted === true : false;
  }

  public sessionTrust(sessionId: string): SessionState["trust"] {
    return this.session(sessionId).trust;
  }

  private session(sessionId: string): SessionState {
    let s = this.sessions.get(sessionId);
    if (!s) {
      s = { trust: "trusted", secretsRead: new Set(), untrustedOrigins: new Set(), personal: { seen: false, items: new Set(), people: new Set() }, history: [] };
      this.sessions.set(sessionId, s);
    }
    return s;
  }

  private decoyIn(text: string): string | undefined {
    return this.options.decoys?.find((d) => d.length >= 8 && text.includes(d));
  }

  private async seal(e: {
    operation: string;
    summary: string;
    outcome: string;
    agentId: string;
    sessionId: string;
    verdict: SecurityVerdict;
    tool?: string;
    inputHash?: string;
    outputHash?: string;
    latencyMs?: number;
    source?: { documentId: string; label: string };
    approval?: { approverId: string; approvedAt: string };
  }): Promise<SealedEntry> {
    const entry = await record(this.options.sink, {
      traceId: e.sessionId,
      at: new Date().toISOString(),
      subjectId: e.agentId,
      tenantId: this.options.tenantId,
      ...(this.options.systemId ? { systemId: this.options.systemId } : {}),
      operation: e.operation,
      summary: e.summary,
      outcome: e.outcome,
      provider: "witness_guard",
      ...(e.latencyMs !== undefined ? { latencyMs: e.latencyMs } : {}),
      ...(e.inputHash ? { payloadProof: { inputHash: e.inputHash, outputHash: e.outputHash ?? "" } } : {}),
      ...(e.source ? { sources: [e.source] } : {}),
      ...(e.tool
        ? {
            actionMetadata: {
              toolName: e.tool,
              ...(e.inputHash ? { toolInputHash: e.inputHash } : {}),
              ...(e.outputHash ? { toolOutputHash: e.outputHash } : {}),
              ...(e.approval ? { humanApproval: { ...e.approval, signature: await sha256(canonical({ ...e.approval, tool: e.tool, inputHash: e.inputHash })) } } : {}),
            },
          }
        : {}),
      security: e.verdict,
    });
    this.options.onEvent?.(entry);
    return entry;
  }
}

/** May a key tied to these agents act as this one? */
export function agentNameAllowed(agents: readonly string[] | undefined, agentId: string): boolean {
  return !agents || agents.some((a) => a === agentId || (a.endsWith("*") && agentId.startsWith(a.slice(0, -1))));
}

/** "*" allows every tool; "prefix*" allows a family, e.g. "mcp__github__*". */
function toolAllowed(agent: AgentPolicy, tool: string): boolean {
  return agent.allowedTools.some((t) => t === tool || t === "*" || (t.endsWith("*") && tool.startsWith(t.slice(0, -1))));
}

/** "./finance//x/../y" and "finance/y" are the same file. */
function tidyPath(p: string): string {
  const out: string[] = [];
  for (const part of p.replace(/\\/g, "/").split("/")) {
    if (part === "..") out.pop();
    else if (part && part !== ".") out.push(part);
  }
  return (p.startsWith("/") ? "/" : "") + out.join("/");
}

/** All text in the arguments, unescaped. */
function leafText(v: unknown): string {
  if (typeof v === "string") return v;
  return v && typeof v === "object" ? Object.values(v).map(leafText).join("\n") : "";
}

function stringArg(args: unknown, key: string): string | undefined {
  if (args && typeof args === "object" && key in args) {
    const v = (args as Record<string, unknown>)[key];
    return typeof v === "string" ? v : undefined;
  }
  return undefined;
}

/** Every piece of text in a value that can say where something goes: text, a list, or an address object. */
function textsIn(value: unknown): string[] {
  if (typeof value === "string") return value.trim() ? [value] : [];
  if (typeof value === "number") return [String(value)];
  if (Array.isArray(value)) return value.flatMap(textsIn);
  if (value && typeof value === "object") {
    // { name, email }: the address counts, not the display name. An unfamiliar shape is read whole.
    const entries = Object.entries(value);
    const address = entries.filter(([k]) => /^(e-?mail|addr|address|mail|to|url|uri|value)$/i.test(k));
    return (address.length ? address : entries).flatMap(([, v]) => textsIn(v));
  }
  return [];
}

/** The destination argument plus any cc and bcc beside it, as written. */
function destinationTexts(args: unknown, destinationArg: string | undefined): string[] {
  if (!destinationArg || !args || typeof args !== "object") return [];
  return Object.entries(args).filter(([k]) => k === destinationArg || /^b?cc$/i.test(k)).flatMap(([, v]) => textsIn(v));
}

/**
 * Every separate destination in a call. Anything that cannot be read as an
 * address or a link is returned as written, so it fails the approved list
 * rather than slipping past it.
 */
function destinationsIn(args: unknown, destinationArg: string | undefined): string[] {
  const out = new Set<string>();
  for (const raw of destinationTexts(args, destinationArg)) {
    let text = raw.trim();
    // One web link, however it is punctuated, unless an address is tacked on after a separator.
    if (/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(text) && !/[,;][^,;]*@/.test(text) && text.split("://").length === 2) { out.add(text); continue; }
    if (/mailto:/i.test(text)) {
      try { text = decodeURIComponent(text); } catch { /* read it as written */ }
      // Only the address parts of a mailto link: the path, and to/cc/bcc.
      text = text.replace(/mailto:/gi, "").replace(/[?&](?!(?:to|cc|bcc)=)[^&=]*=[^&]*/gi, "").replace(/[?&](?:to|cc|bcc)=/gi, ",");
    }
    // "Marsh, Ada" <ada@x.example>: a comma inside a quoted name is not a separator.
    for (const part of text.replace(/"([^"]*)"/g, (_q, name: string) => name.replace(/[,;]/g, " ")).split(/[,;\r\n]+/).map((p) => p.trim()).filter(Boolean)) {
      const links = part.match(/[a-z][a-z0-9+.-]*:\/\/[^\s<>"]+/gi) ?? [];
      const addresses = links.reduce((t, l) => t.split(l).join(" "), part).match(/[^\s<>"'()]+@[^\s<>"'()]+/g) ?? [];
      const found = [...links, ...addresses];
      for (const d of found.length ? found : [part]) out.add(d);
    }
  }
  return [...out];
}

function destinationAllowed(destination: string, allowed: readonly string[]): boolean {
  const d = destination.toLowerCase();
  let host = d;
  if (d.includes("://")) { try { host = new URL(d).hostname; } catch { return false; } }
  else if (d.includes("@")) {
    const parts = d.split("@");
    if (parts.length !== 2) return false; // Mail systems disagree about where such an address goes.
    host = parts[1]!;
  }
  return allowed.some((a) => host === a.toLowerCase() || host.endsWith(`.${a.toLowerCase()}`));
}
