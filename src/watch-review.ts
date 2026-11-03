/**
 * Learning from what the guard flagged.
 *
 * People mark each flagged or blocked action as a real problem or a false
 * alarm. Their answers are sealed into the evidence like any other action, so
 * the tuning itself is auditable. From those answers, and from what agents
 * actually did, Witness suggests policy changes. Nothing is applied until a
 * person picks the changes, and the new policy is versioned and sealed as usual.
 */

import type { SealedEntry, SecurityFinding } from "./contract.ts";
import type { AgentPolicy } from "./guard.ts";
import type { WitnessPolicyFile } from "./workspace.ts";

export type FeedbackLabel = "real" | "false_alarm";

export interface ReviewItem {
  readonly seq: number;
  readonly at: string;
  readonly agentId: string;
  readonly tool: string;
  /** "watch" when it was let through in watch-only mode, "enforce" when it was stopped. */
  readonly mode: "watch" | "enforce";
  /** What enforcement did, or would have done. */
  readonly decision: "review" | "block";
  readonly findings: readonly SecurityFinding[];
  readonly feedback?: { readonly label: FeedbackLabel; readonly by: string; readonly at: string; readonly note?: string; readonly seq: number };
}

export interface RuleSummary {
  readonly rule: string;
  readonly flagged: number;
  readonly real: number;
  readonly falseAlarm: number;
  readonly unreviewed: number;
}

export type ChangeKind = "add_tool" | "add_destination" | "new_agent" | "narrow_wildcard";

export interface SuggestedChange {
  /** Stable for the same evidence: the console sends it back to apply the change. */
  readonly id: string;
  readonly kind: ChangeKind;
  readonly agentId: string;
  /** The tool or destination, or the tools for new_agent and narrow_wildcard. */
  readonly value: string | readonly string[];
  readonly why: string;
  /** Entries this change is based on. */
  readonly evidence: readonly number[];
}

export interface WatchReview {
  readonly items: readonly ReviewItem[];
  readonly rules: readonly RuleSummary[];
  readonly totals: { readonly flagged: number; readonly real: number; readonly falseAlarm: number; readonly unreviewed: number };
  readonly suggestions: readonly SuggestedChange[];
  /** Tools each agent may use but did not use in the evidence: candidates to remove by hand. */
  readonly unused: readonly { readonly agentId: string; readonly tools: readonly string[] }[];
  readonly basedOn: { readonly entries: number; readonly from: string | null; readonly to: string | null };
}

/** Findings that are context, not the reason for a decision, and are not worth a review of their own. */
const NOT_REVIEWABLE = new Set(["enforcement.agent_frozen"]);

/** Turn evidence into the review list, the per-rule tally and suggested policy changes. */
export function buildWatchReview(entries: Iterable<SealedEntry>, policy: WitnessPolicyFile): WatchReview {
  const items = new Map<number, Omit<ReviewItem, "feedback">>();
  const feedback = new Map<number, NonNullable<ReviewItem["feedback"]>>();
  // Tools each agent ran, with the entries that show it.
  const used = new Map<string, Map<string, number[]>>();
  let count = 0;
  let from: string | null = null;
  let to: string | null = null;

  for (const e of entries) {
    count++;
    from ??= e.at;
    to = e.at;
    const tool = e.actionMetadata?.toolName;
    const sec = e.security;
    if (e.operation === "watch_feedback") {
      const m = e.metadata as { seq?: number; label?: FeedbackLabel; note?: string } | undefined;
      if (typeof m?.seq === "number" && (m.label === "real" || m.label === "false_alarm")) {
        feedback.set(m.seq, { label: m.label, by: e.subjectId, at: e.at, seq: e.seal.seq, ...(m.note ? { note: m.note } : {}) });
      }
      continue;
    }
    if (!tool || !sec) continue;
    if (e.operation === "tool_call_authorized") {
      const byTool = used.get(e.subjectId) ?? new Map<string, number[]>();
      byTool.set(tool, [...(byTool.get(tool) ?? []), e.seal.seq]);
      used.set(e.subjectId, byTool);
    }
    const watched = e.operation === "tool_call_authorized" && sec.watchOnly;
    const blocked = e.operation === "tool_call_blocked";
    if (!watched && !blocked) continue;
    const findings = sec.findings.filter((f) => !NOT_REVIEWABLE.has(f.rule));
    // A call refused only because the agent was already frozen says nothing about the rules.
    if (!findings.length) continue;
    items.set(e.seal.seq, {
      seq: e.seal.seq,
      at: e.at,
      agentId: e.subjectId,
      tool,
      mode: watched ? "watch" : "enforce",
      decision: watched ? sec.watchOnly!.wouldHave : sec.decision === "review" ? "review" : "block",
      findings,
    });
  }

  const reviewed: ReviewItem[] = [...items.values()].map((i) => (feedback.has(i.seq) ? { ...i, feedback: feedback.get(i.seq)! } : i));

  const tally = new Map<string, { flagged: number; real: number; falseAlarm: number; unreviewed: number }>();
  for (const i of reviewed) {
    for (const rule of new Set(i.findings.map((f) => f.rule))) {
      const t = tally.get(rule) ?? { flagged: 0, real: 0, falseAlarm: 0, unreviewed: 0 };
      t.flagged++;
      if (i.feedback?.label === "real") t.real++;
      else if (i.feedback?.label === "false_alarm") t.falseAlarm++;
      else t.unreviewed++;
      tally.set(rule, t);
    }
  }
  const rules = [...tally.entries()].map(([rule, t]) => ({ rule, ...t })).sort((a, b) => b.falseAlarm - a.falseAlarm || b.flagged - a.flagged);

  return {
    items: reviewed.sort((a, b) => b.seq - a.seq),
    rules,
    totals: {
      flagged: reviewed.length,
      real: reviewed.filter((i) => i.feedback?.label === "real").length,
      falseAlarm: reviewed.filter((i) => i.feedback?.label === "false_alarm").length,
      unreviewed: reviewed.filter((i) => !i.feedback).length,
    },
    suggestions: suggest(reviewed, used, policy),
    unused: unusedTools(used, policy),
    basedOn: { entries: count, from, to },
  };
}

function suggest(items: readonly ReviewItem[], used: Map<string, Map<string, number[]>>, policy: WitnessPolicyFile): SuggestedChange[] {
  const out = new Map<string, SuggestedChange>();
  const add = (c: Omit<SuggestedChange, "id">) => {
    const id = `${c.kind}:${c.agentId}:${Array.isArray(c.value) ? c.value.join(",") : c.value}`;
    const prev = out.get(id);
    out.set(id, { ...c, id, evidence: [...new Set([...(prev?.evidence ?? []), ...c.evidence])].sort((a, b) => a - b) });
  };
  // Anything a person called a real problem must never be turned into an allowance.
  const realTools = new Set(items.filter((i) => i.feedback?.label === "real").map((i) => `${i.agentId}\u0000${i.tool}`));
  const falseAlarms = items.filter((i) => i.feedback?.label === "false_alarm");

  for (const i of falseAlarms) {
    const agent = policy.agents[i.agentId];
    for (const f of i.findings) {
      if (f.rule === "policy.tool_not_allowed" && agent && policy.tools[i.tool] && !agent.allowedTools.includes(i.tool) && !realTools.has(`${i.agentId}\u0000${i.tool}`)) {
        add({ kind: "add_tool", agentId: i.agentId, value: i.tool, why: `Marked a false alarm: ${i.agentId} needs ${i.tool} for its work`, evidence: [i.seq, ...(i.feedback ? [i.feedback.seq] : [])] });
      }
      if (f.rule === "exfiltration.unapproved_destination" && agent) {
        const domain = destinationDomain(f.description);
        if (domain && !(agent.allowedDestinations ?? []).some((d) => d.toLowerCase() === domain)) {
          add({ kind: "add_destination", agentId: i.agentId, value: domain, why: `Marked a false alarm: ${domain} is a normal place for ${i.agentId} to send to`, evidence: [i.seq, ...(i.feedback ? [i.feedback.seq] : [])] });
        }
      }
    }
    if (!agent && i.findings.some((f) => f.rule === "policy.unknown_agent")) {
      const tools = [...(used.get(i.agentId)?.keys() ?? [i.tool])].filter((t) => policy.tools[t] && !realTools.has(`${i.agentId}\u0000${t}`)).sort();
      if (tools.length) {
        add({ kind: "new_agent", agentId: i.agentId, value: tools, why: `Marked a false alarm: ${i.agentId} is a real agent. It would be allowed only the tools it used`, evidence: [i.seq, ...(i.feedback ? [i.feedback.seq] : [])] });
      }
    }
  }

  // Tighten: an agent allowed everything gets the list of what it actually used.
  for (const [agentId, agent] of Object.entries(policy.agents)) {
    if (!agent.allowedTools.includes("*")) continue;
    const byTool = used.get(agentId);
    if (!byTool?.size) continue;
    const tools = [...byTool.keys()].filter((t) => !realTools.has(`${agentId}\u0000${t}`)).sort();
    if (!tools.length) continue;
    add({ kind: "narrow_wildcard", agentId, value: tools, why: `${agentId} may use any tool but only used ${tools.length}. Allowing only those closes the door on everything else`, evidence: [...byTool.values()].flat().slice(-20) });
  }
  return [...out.values()];
}

function unusedTools(used: Map<string, Map<string, number[]>>, policy: WitnessPolicyFile) {
  const out: { agentId: string; tools: string[] }[] = [];
  for (const [agentId, agent] of Object.entries(policy.agents)) {
    const byTool = used.get(agentId);
    if (!byTool?.size) continue; // No activity tells us nothing.
    const tools = agent.allowedTools.filter((t) => !t.includes("*") && !byTool.has(t));
    if (tools.length) out.push({ agentId, tools });
  }
  return out;
}

/** The domain named in an unapproved-destination finding ("Destination x is not on…"). */
function destinationDomain(description: string): string | null {
  const m = /^Destination (\S+) is not on/.exec(description);
  if (!m) return null;
  const d = m[1]!.toLowerCase();
  if (d.includes("@")) return d.split("@").pop() || null;
  try { return new URL(d).hostname || null; } catch { return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d) ? d : null; }
}

/** The policy with the chosen changes applied. Throws if an id is not among the current suggestions. */
export function applySuggestions(policy: WitnessPolicyFile, suggestions: readonly SuggestedChange[], ids: readonly string[]): WitnessPolicyFile {
  const chosen = ids.map((id) => {
    const c = suggestions.find((s) => s.id === id);
    if (!c) throw Object.assign(new Error(`Suggestion ${id} no longer applies; reload the review`), { status: 409 });
    return c;
  });
  const agents: Record<string, AgentPolicy> = { ...policy.agents };
  for (const c of chosen) {
    const a = agents[c.agentId];
    if (c.kind === "new_agent") {
      agents[c.agentId] = { allowedTools: [...(c.value as string[])] };
    } else if (!a) {
      throw Object.assign(new Error(`Agent ${c.agentId} is no longer in the policy`), { status: 409 });
    } else if (c.kind === "add_tool") {
      agents[c.agentId] = { ...a, allowedTools: [...new Set([...a.allowedTools, c.value as string])] };
    } else if (c.kind === "add_destination") {
      agents[c.agentId] = { ...a, allowedDestinations: [...new Set([...(a.allowedDestinations ?? []), c.value as string])] };
    } else if (c.kind === "narrow_wildcard") {
      agents[c.agentId] = { ...a, allowedTools: [...(c.value as string[])] };
    }
  }
  return { ...policy, agents };
}
