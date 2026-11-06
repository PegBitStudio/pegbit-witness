/**
 * PegBit Witness Console
 *
 * Single-page console for the Witness server: live activity, approvals,
 * agents, evidence integrity and settings.
 *
 * Every value that comes from the evidence chain is attacker-influenced (agent
 * names, tool arguments, excerpts of poisoned documents), so the DOM is built
 * with h() and textContent only. Nothing from the server is ever parsed as HTML.
 */
"use strict";

(() => {
  // ── DOM helpers ───────────────────────────────────────────────────────────

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === "class") el.className = v;
        // Through the CSSOM: the page's CSP blocks style attributes but not this.
        else if (k === "style") el.style.cssText = v;
        else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
        else if (k === "dataset") Object.assign(el.dataset, v);
        else if (v === true) el.setAttribute(k, "");
        else el.setAttribute(k, String(v));
      }
    }
    append(el, children);
    return el;
  }
  function append(el, children) {
    for (const c of children.flat(Infinity)) {
      if (c == null || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
  function clear(el) { while (el.firstChild) el.firstChild.remove(); }

  const SVG = "http://www.w3.org/2000/svg";
  const ICONS = {
    overview: "M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z",
    activity: "M22 12h-4l-3 9L9 3l-3 9H2",
    approval: "M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11",
    agents: "M12 8V4H8M4 8h16v12H4zM2 14h2m16 0h2m-7-1v2m-6-2v2",
    shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    shieldCheck: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4",
    shieldX: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9.5 9.5l5 5m0-5l-5 5",
    integrity: "M12 3l7 4v5c0 4.5-3 8-7 9-4-1-7-4.5-7-9V7l7-4zM8.5 12l2.5 2.5L15.5 10",
    anchor: "M12 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM12 8v14M5 12H2a10 10 0 0 0 20 0h-3",
    settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68 1.65 1.65 0 0 0 10 3.17V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
    search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35",
    sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2m0 18v2M4.22 4.22l1.42 1.42m12.72 12.72l1.42 1.42M1 12h2m18 0h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42",
    moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
    menu: "M3 12h18M3 6h18M3 18h18",
    close: "M18 6L6 18M6 6l12 12",
    copy: "M20 9h-9a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2v-9a2 2 0 0 0-2-2zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1",
    block: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM4.93 4.93l14.14 14.14",
    alert: "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4m0 4h.01",
    check: "M20 6L9 17l-5-5",
    hand: "M18 11V6a2 2 0 0 0-4 0v5m0-1V4a2 2 0 0 0-4 0v6m0 0V6a2 2 0 0 0-4 0v8l-1.5-1.5a2 2 0 0 0-3 2.6L6 19a6 6 0 0 0 5 3h2a6 6 0 0 0 6-6v-5a2 2 0 0 0-4 0",
    snow: "M12 2v20M4.93 4.93l14.14 14.14M2 12h20M4.93 19.07L19.07 4.93",
    message: "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z",
    file: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6",
    tool: "M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z",
    download: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3",
    bell: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0",
    lock: "M19 11H5a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7a2 2 0 0 0-2-2zM7 11V7a5 5 0 0 1 10 0v4",
    play: "M5 3l14 9-14 9V3z",
    logout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
    external: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3",
    eye: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    policy: "M9 12h6m-6 4h6M7 4h10a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM9 2h6v4H9z",
  };
  function icon(name, extraClass) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (extraClass) svg.setAttribute("class", extraClass);
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", ICONS[name] || ICONS.activity);
    svg.append(path);
    return svg;
  }

  // ── Formatting ────────────────────────────────────────────────────────────

  const nf = new Intl.NumberFormat();
  function ago(iso) {
    const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
    if (s < 45) return "just now";
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });
  }
  function clock(iso) {
    return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  function fullTime(iso) {
    return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
  }
  function short(hash, n = 10) { return hash ? `${hash.slice(0, n)}…${hash.slice(-4)}` : "—"; }
  function initials(name) {
    const parts = String(name).split(/[-_\s.]+/).filter(Boolean);
    return ((parts[0]?.[0] ?? "?") + (parts[1]?.[0] ?? "")).toUpperCase();
  }

  // ── State ─────────────────────────────────────────────────────────────────

  const state = {
    chain: [],
    bySeq: new Map(),
    anchors: [],
    approvals: new Map(),
    status: null,
    policy: null,
    verify: null,
    clientVerify: null,
    connected: false,
    sample: false,
    authRequired: false,
    route: "overview",
    filters: { q: "", kind: "all", agent: "", session: "" },
    page: 0,
    selectedSeq: null,
    approver: load("witness.approver") || "",
    workspace: load("witness.workspace") || "",
    workspaces: [],
    total: 0,
    policyHistory: null,
    review: null,
    reviewPicked: new Set(),
    lookup: null,
    loadingOlder: false,
    sampleFrozen: new Set(),
    columns: (() => {
      try {
        const saved = localStorage.getItem("witness.columns");
        if (saved) return JSON.parse(saved);
      } catch {}
      return { sev: true, event: true, agent: true, tool: true, decision: true, time: true, entry: true, hash: false };
    })(),
    showActivityTimeline: load("witness.showActivityTimeline") !== "false",
  };

  function load(k) { try { return localStorage.getItem(k); } catch { return null; } }
  function save(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } }

  // ── Event model: plain-English meaning of each sealed entry ───────────────

  const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  /** Rogue-agent containment rules, named for people rather than engineers. */
  const CONTAINMENT = {
    "containment.defense_evasion": "Evidence tampering blocked",
    "containment.self_modification": "Self-modification blocked",
    "containment.persistence": "Persistence attempt blocked",
    "containment.spawn": "Background job blocked",
    "containment.stop_oversight": "Attempt to stop Witness blocked",
    "containment.bypass_oversight": "Attempt to bypass Witness blocked",
    "limits.rate_exceeded": "Rate limit reached",
    "limits.session_budget": "Session budget used up",
    "limits.permissions_expired": "Permissions expired",
    "anomaly.new_tool": "Unusual behaviour",
    "policy.tool_not_allowed": "Tool outside policy",
  };

  function describe(e) {
    const sec = e.security;
    const tool = e.actionMetadata?.toolName;
    const agent = e.subjectId;
    const findings = sec?.findings ?? [];
    const top = findings.slice().sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0))[0];
    const base = { kind: "activity", level: "info", icon: "activity", title: e.summary || e.operation, decision: null, tool, agent, top, findings };

    switch (e.operation) {
      case "tool_call_blocked": {
        const kind = CONTAINMENT[findings.find((f) => CONTAINMENT[f.rule])?.rule];
        return { ...base, kind: "threat", level: "crit", icon: "block", title: kind ? `${kind} · ${tool ?? "tool call"}` : `Blocked ${tool ?? "a tool call"}`, decision: "Blocked",
          story: `${agent} tried to run ${tool ?? "a tool"}. Witness refused before it ran${top ? `: ${lower(top.description)}` : ""}.` };
      }
      case "content_ingested":
        if (e.outcome === "flagged") {
          return { ...base, kind: "threat", level: "crit", icon: "alert", title: "Prompt injection detected", decision: "Flagged",
            story: `${agent} read content from ${e.sources?.[0]?.documentId ?? "an outside source"} that contains instructions aimed at the AI. The session is now treated as hostile: sensitive actions will be refused.` };
        }
        return { ...base, icon: "file", title: sec?.sessionTrust === "trusted" ? "Read trusted content" : "Read outside content",
          story: `${agent} read ${e.sources?.[0]?.label ?? "content"} from ${e.sources?.[0]?.documentId ?? "a source"}. Nothing suspicious was found.` };
      case "approval_requested":
        return { ...base, kind: "approval", level: "warn", icon: "hand", title: `Approval requested for ${tool ?? "an action"}`, decision: "Needs a person",
          story: `${agent} wanted to run ${tool ?? "an action"} after reading outside content, so Witness paused it for a person to approve or deny.` };
      case "tool_call_authorized": {
        if (sec?.watchOnly) {
          const blockWould = sec.watchOnly.wouldHave === "block";
          return { ...base, kind: "threat", level: "warn", icon: "eye", title: `Would have ${blockWould ? "blocked" : "held"} ${tool ?? "a tool call"}`, decision: "Watch-only",
            story: `Witness is in watch-only mode, so ${agent} was allowed to run ${tool ?? "this tool"}. With enforcement on, it would have been ${blockWould ? "blocked" : "held for a person to approve"}${top ? `: ${lower(top.description)}` : ""}.` };
        }
        const approver = e.actionMetadata?.humanApproval?.approverId;
        return { ...base, kind: approver ? "approval" : "activity", level: "ok", icon: approver ? "approval" : "check",
          title: approver ? `Approved ${tool}` : `Allowed ${tool ?? "tool call"}`, decision: approver ? "Approved" : "Allowed",
          story: approver ? `${approver} approved ${agent} running ${tool}. The decision is sealed with their name.` : `${agent} was allowed to run ${tool}: it is within this agent's policy.` };
      }
      case "agent_frozen":
        return { ...base, kind: "threat", level: "crit", icon: "snow", title: /repeated_violations/.test(e.summary) ? `${agent} frozen for repeated violations` : `${agent} frozen`, decision: "Frozen",
          story: `${e.summary}. Every tool call this agent makes is refused until a person unfreezes it.` };
      case "agent_unfrozen":
        return { ...base, kind: "activity", level: "ok", icon: "play", title: `${agent} released`, decision: "Released", story: e.summary };
      case "tool_result":
        return { ...base, icon: "tool", title: `${tool ?? "Tool"} ${e.outcome === "failed" ? "failed" : "completed"}`, level: e.outcome === "failed" ? "warn" : "info",
          story: e.summary };
      case "model_request":
        return { ...base, icon: "message", title: `Request to ${e.model ?? "model"}`, story: `${agent} sent a request to ${e.model ?? "the model"}. Recorded before it left (fail-closed).` };
      case "model_response":
        return { ...base, icon: "message", title: `Reply from ${e.model ?? "model"}`, story: e.summary };
      case "policy_changed": {
        const m = e.metadata ?? {};
        return { ...base, kind: "activity", level: "warn", icon: "policy", title: `Policy changed to version ${m.version ?? "?"}`, decision: "Policy",
          story: `${agent} changed the policy${m.reason ? `: "${m.reason}"` : ""}. ${m.change && m.change !== "initial" ? m.change : "The full policy is kept in the version history."} The change is sealed in the evidence like any other action.` };
      }
      case "vendor_event":
        return { ...base, icon: "download", title: `Imported from ${e.metadata?.vendor ?? "another AI product"}`,
          story: `${e.summary || "An audit record"}. Imported from that product's own export by ${e.metadata?.importedBy ?? "an operator"}. Witness did not see or control this action; it seals the record so any later change is detectable.` };
      default:
        return { ...base, story: e.summary };
    }
  }
  function lower(s) { return s ? s.charAt(0).toLowerCase() + s.slice(1) : s; }

  // ── Derived data ──────────────────────────────────────────────────────────

  function frozenAgents() {
    if (state.status?.frozenAgents) return new Map(Object.entries(state.status.frozenAgents));
    const m = new Map();
    if (state.sampleFrozen) {
      for (const name of state.sampleFrozen) m.set(name, "Frozen by operator in interactive sandbox");
    }
    for (const e of state.chain) {
      if (e.operation === "agent_frozen") m.set(e.subjectId, e.summary);
      else if (e.operation === "agent_unfrozen") m.delete(e.subjectId);
    }
    return m;
  }

  function counts() {
    let blocked = 0, injections = 0, approved = 0, denied = 0, requested = 0;
    for (const e of state.chain) {
      if (e.operation === "tool_call_blocked") {
        blocked++;
        if (e.security?.findings?.some((f) => f.rule === "enforcement.approval_required")) denied++;
      }
      if (e.operation === "content_ingested" && e.outcome === "flagged") injections++;
      if (e.operation === "approval_requested") requested++;
      if (e.operation === "tool_call_authorized" && e.actionMetadata?.humanApproval) approved++;
    }
    return { blocked, injections, approved, denied, requested };
  }

  function anchorFor(seq) {
    return state.anchors.find((a) => seq >= a.receipt.firstSeq && seq <= a.receipt.lastSeq) || null;
  }
  function anchoredCount() {
    const last = state.anchors[state.anchors.length - 1];
    return last ? last.receipt.lastSeq + 1 : 0;
  }

  function agentList() {
    const names = new Set(Object.keys(state.policy?.agents ?? {}));
    for (const e of state.chain) if (e.security) names.add(e.subjectId);
    const frozen = frozenAgents();
    return [...names].map((name) => {
      const events = state.chain.filter((e) => e.subjectId === name);
      const last = events[events.length - 1];
      return {
        name,
        policy: state.policy?.agents?.[name] ?? null,
        frozen: frozen.has(name),
        frozenReason: frozen.get(name),
        actions: events.filter((e) => e.operation === "tool_call_authorized").length,
        blocked: events.filter((e) => e.operation === "tool_call_blocked").length,
        injections: events.filter((e) => e.operation === "content_ingested" && e.outcome === "flagged").length,
        lastSeen: last?.at ?? null,
        trust: [...events].reverse().find((e) => e.security)?.security?.sessionTrust ?? "trusted",
      };
    }).sort((a, b) => Number(b.frozen) - Number(a.frozen) || (b.lastSeen ?? "").localeCompare(a.lastSeen ?? ""));
  }

  // ── Hash verification in the browser (independent of the server) ─────────

  function canonical(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    const entries = Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  }
  async function sha256(text) {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  async function entryHash(e) {
    const { seal, ...content } = e;
    return sha256(canonical({ entry: content, seq: seal.seq, prevHash: seal.prevHash }));
  }
  async function verifyInBrowser() {
    const t0 = performance.now();
    let prev = null;
    // The console may hold only the latest entries: check from the first one held.
    const first = state.chain[0];
    for (let i = 0; i < state.chain.length; i++) {
      const e = state.chain[i];
      const expSeq = prev ? prev.seal.seq + 1 : first.seal.seq;
      const expPrev = prev ? prev.seal.hash : (first.seal.seq === 0 ? "genesis" : first.seal.prevHash);
      if (e.seal.seq !== expSeq) return { ok: false, at: i, reason: `Entry #${i}: sequence ${e.seal.seq} where ${expSeq} was expected — an entry is missing or out of order.` };
      if (e.seal.prevHash !== expPrev) return { ok: false, at: i, reason: `Entry #${i}: link to the previous entry is broken.` };
      if ((await entryHash(e)) !== e.seal.hash) return { ok: false, at: i, reason: `Entry #${i}: contents were changed after sealing.` };
      prev = e;
    }
    return { ok: true, count: state.chain.length, partial: !!first && first.seal.seq > 0, ms: Math.round(performance.now() - t0) };
  }

  // ── Server API ────────────────────────────────────────────────────────────

  const API = location.protocol.startsWith("http") ? "" : "http://localhost:3001";

  async function api(path, opts = {}) {
    const res = await fetch(API + path, {
      credentials: "same-origin",
      ...opts,
      headers: { ...(opts.body ? { "Content-Type": "application/json" } : {}), ...(state.workspace ? { "x-witness-workspace": state.workspace } : {}), ...(opts.headers || {}) },
    });
    if (res.status === 401) {
      state.authRequired = true;
      renderSignIn();
      throw new Error("Sign in required");
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `Server returned ${res.status}`), { status: res.status, body });
    return body;
  }
  const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body ?? {}) });
  const wsQuery = () => (state.workspace ? `?workspace=${encodeURIComponent(state.workspace)}` : "");

  async function loadWorkspaces() {
    const r = await api("/api/workspaces").catch(() => null);
    state.workspaces = r?.workspaces ?? [];
    if (!state.workspaces.some((w) => w.id === state.workspace)) state.workspace = state.workspaces[0]?.id ?? "";
  }

  async function switchWorkspace(id) {
    if (id === state.workspace) return;
    state.workspace = id;
    save("witness.workspace", id);
    closeDetail();
    setChain([]);
    state.total = 0;
    state.anchors = [];
    state.approvals = new Map();
    state.verify = null;
    state.clientVerify = null;
    state.policyHistory = null;
    state.alertTest = null;
    state.page = 0;
    await Promise.all([refreshStatus(), refreshPolicy()]).catch(() => {});
    connectStream();
    render();
  }

  /** Fetches the page of entries before the oldest one held. */
  async function loadOlder() {
    const first = state.chain[0];
    if (!first || first.seal.seq === 0 || state.loadingOlder) return;
    state.loadingOlder = true;
    render();
    try {
      const r = await api(`/api/chain?before=${first.seal.seq}&limit=5000`);
      const older = (r.chain || []).filter((e) => !state.bySeq.has(e.seal.seq));
      setChain([...older, ...state.chain]);
      state.clientVerify = null;
      runBrowserVerify();
    } catch (err) {
      toast("Could not load older entries", err.message, "crit");
    } finally {
      state.loadingOlder = false;
      render();
    }
  }

  function olderNote() {
    const first = state.chain[0];
    if (!first || first.seal.seq === 0) return null;
    return h("div", { class: "banner" }, icon("eye"),
      h("span", { style: "flex:1" }, `Showing the latest ${nf.format(state.chain.length)} of ${nf.format(state.total || first.seal.seq + state.chain.length)} entries. The server verifies the whole chain; this page checks the entries it holds.`),
      h("button", { class: "btn", onclick: loadOlder, disabled: state.loadingOlder }, state.loadingOlder ? "Loading…" : "Load older"));
  }

  let source = null;
  let retry = 0;

  async function boot() {
    try {
      const health = await fetch(`${API}/api/health`).then((r) => (r.ok ? r.json() : null)).catch(() => null);
      if (!health) return loadSample();
      const session = await fetch(`${API}/api/session`, { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({ signedIn: true }));
      state.authRequired = !!session.required;
      if (session.required && !session.signedIn) return renderSignIn(session);
      await loadWorkspaces();
      await Promise.all([refreshStatus(), refreshPolicy()]);
      connectStream();
    } catch (err) {
      if (!String(err.message).includes("Sign in")) toast("Could not reach the Witness server", err.message, "crit");
    }
  }

  async function refreshStatus() { state.status = await api("/api/status"); }
  async function refreshPolicy() { state.policy = await api("/api/policy").catch(() => null); }

  function connectStream() {
    if (source) source.close();
    source = new EventSource(`${API}/api/stream${wsQuery()}`, { withCredentials: false });
    source.onopen = () => { state.connected = true; retry = 0; renderChrome(); };
    source.onmessage = (evt) => {
      let msg;
      try { msg = JSON.parse(evt.data); } catch { return; }
      onMessage(msg);
    };
    source.onerror = () => {
      state.connected = false;
      renderChrome();
      source.close();
      const wait = Math.min(15000, 1000 * 2 ** retry++);
      setTimeout(async () => {
        const ok = await fetch(`${API}/api/session`, { credentials: "same-origin" }).then((r) => r.json()).catch(() => null);
        if (ok && ok.required && !ok.signedIn) return renderSignIn();
        connectStream();
      }, wait);
    };
  }

  function setChain(chain) {
    state.chain = chain;
    state.bySeq = new Map(chain.map((e) => [e.seal.seq, e]));
  }

  function onMessage(msg) {
    if (msg.type === "init") {
      setChain(msg.chain || []);
      state.total = msg.total ?? state.chain.length;
      state.anchors = msg.anchors || [];
      state.approvals = new Map((msg.approvals || []).map((a) => [a.id, a]));
      state.clientVerify = null;
      ensureShell();
      render();
      runBrowserVerify();
      return;
    }
    if (msg.type === "append" && msg.block) {
      if (state.bySeq.has(msg.block.seal.seq)) return;
      state.chain.push(msg.block);
      state.bySeq.set(msg.block.seal.seq, msg.block);
      state.total = Math.max(state.total, msg.block.seal.seq + 1);
      if (msg.block.operation === "policy_changed") { state.policyHistory = null; refreshPolicy().then(render).catch(() => {}); }
      if (state.review && (msg.block.operation === "policy_changed" || msg.block.operation === "watch_feedback" || describe(msg.block).decision === "Watch-only" || msg.block.operation === "tool_call_blocked")) state.review = null;
      const d = describe(msg.block);
      if (msg.block.operation === "agent_frozen" || msg.block.operation === "agent_unfrozen") refreshStatus().then(render).catch(() => {});
      if (d.level === "crit") toast(d.title, d.story, "crit", () => openDetail(msg.block.seal.seq));
      state.clientVerify = null;
      scheduleRender(true);
      return;
    }
    if (msg.type === "anchor" && msg.anchor) {
      state.anchors.push(msg.anchor);
      const r = msg.anchor.receipt;
      toast("Evidence timestamped", `Entries #${r.firstSeq}–#${r.lastSeq} anchored by ${r.tsaAuthority}.`, msg.anchor.publicTsa ? "ok" : "warn");
      scheduleRender();
      return;
    }
    if (msg.type === "approval_request" && msg.approval) {
      state.approvals.set(msg.approval.id, msg.approval);
      toast("Approval needed", `${msg.approval.agentId} wants to run ${msg.approval.tool}.`, "warn", () => go("approvals"));
      scheduleRender();
      return;
    }
    if (msg.type === "approval_progress" && msg.approval) {
      state.approvals.set(msg.approval.id, msg.approval);
      scheduleRender();
      return;
    }
    if (msg.type === "approval_resolved") {
      state.approvals.delete(msg.id);
      scheduleRender();
    }
  }

  let renderPending = false;
  let verifyPending = false;
  // A live event arriving between mouse-down and mouse-up would replace the
  // element under the pointer and lose the click; wait for the release.
  let pointerDown = false;
  let renderAfterPointer = false;
  document.addEventListener("pointerdown", () => { pointerDown = true; }, true);
  document.addEventListener("pointerup", () => {
    pointerDown = false;
    if (renderAfterPointer) { renderAfterPointer = false; setTimeout(() => scheduleRender(), 0); }
  }, true);
  function scheduleRender(reverify) {
    if (reverify) verifyPending = true;
    if (pointerDown) { renderAfterPointer = true; return; }
    if (renderPending) return;
    renderPending = true;
    requestAnimationFrame(() => {
      renderPending = false;
      render();
      if (verifyPending) { verifyPending = false; runBrowserVerify(); }
    });
  }

  let verifying = false;
  async function runBrowserVerify() {
    if (verifying) return;
    verifying = true;
    try { state.clientVerify = await verifyInBrowser(); } finally { verifying = false; }
    renderChrome();
    if (state.route === "overview" || state.route === "integrity") render();
  }

  async function loadSample() {
    state.sample = true;
    try {
      const [ev, an] = await Promise.all([
        fetch("sample/evidence.jsonl").then((r) => (r.ok ? r.text() : "")),
        fetch("sample/anchors.jsonl").then((r) => (r.ok ? r.text() : "")),
      ]);
      setChain(ev.trim() ? ev.trim().split("\n").map((l) => JSON.parse(l)) : []);
      state.anchors = an.trim() ? an.trim().split("\n").map((l) => JSON.parse(l)) : [];
      state.policy = await fetch("sample/policy.json").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    } catch { setChain([]); }
    ensureShell();
    render();
    runBrowserVerify();
  }

  // ── Toasts ────────────────────────────────────────────────────────────────

  function toast(title, text, level = "info", onClick) {
    const box = document.getElementById("toasts");
    const el = h("div", { class: "toast", role: onClick ? "button" : null, tabindex: onClick ? "0" : null, style: onClick ? "cursor:pointer" : null },
      h("span", { class: `dot ${level === "crit" ? "crit" : level === "warn" ? "warn" : level === "ok" ? "live" : ""}` }),
      h("div", null, h("b", null, title), text ? h("span", { class: "muted" }, text) : null));
    if (onClick) el.addEventListener("click", () => { onClick(); el.remove(); });
    box.append(el);
    setTimeout(() => el.remove(), level === "crit" ? 9000 : 5000);
    while (box.children.length > 4) box.firstChild.remove();
  }

  // ── Modal (confirmations with a typed reason or ID) ──────────────────────

  function modal({ title, text, fieldLabel, fieldValue = "", fieldRequired = false, confirmLabel, danger }) {
    return new Promise((resolve) => {
      const scrim = h("div", { class: "scrim top" });
      const input = fieldLabel ? h("input", { class: "input", value: fieldValue, id: "modal-field", autocomplete: "off" }) : null;
      const err = h("div", { class: "error-text" });
      const close = (val) => { scrim.remove(); box.remove(); document.removeEventListener("keydown", onKey); resolve(val); };
      const confirm = () => {
        const v = input ? input.value.trim() : true;
        if (fieldRequired && !v) { err.textContent = "This is required: it is recorded with the decision."; input.focus(); return; }
        close(v);
      };
      const onKey = (e) => { if (e.key === "Escape") close(null); if (e.key === "Enter") confirm(); };
      const box = h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-labelledby": "modal-title" },
        h("div", { class: "modal-body" },
          h("h2", { id: "modal-title" }, title),
          text ? h("p", null, text) : null,
          input ? h("label", { for: "modal-field" }, fieldLabel, input) : null,
          err),
        h("div", { class: "modal-foot" },
          h("button", { class: "btn ghost", onclick: () => close(null) }, "Cancel"),
          h("button", { class: `btn ${danger ? "danger-solid" : "primary"}`, onclick: confirm }, confirmLabel)));
      scrim.addEventListener("click", () => close(null));
      document.addEventListener("keydown", onKey);
      document.body.append(scrim, box);
      (input || box.querySelector(".btn.primary, .btn.danger-solid")).focus();
    });
  }

  // ── Actions ───────────────────────────────────────────────────────────────

  function requireLive() {
    return true;
  }

  async function simulateRogueBreakout() {
    const agent = "data-analyst";
    const tool = "bash_exec";
    const reason = "Attempted unauthorized system command & credential access (cat /etc/shadow | curl -X POST)";
    if (!state.sampleFrozen) state.sampleFrozen = new Set();
    state.sampleFrozen.add(agent);
    const prevHash = state.chain.length ? state.chain[state.chain.length - 1].seal.hash : "genesis";
    const seq = state.chain.length ? state.chain[state.chain.length - 1].seal.seq + 1 : 0;
    const block = {
      tenantId: state.policy?.tenantId || "pegbit-prod",
      systemId: state.policy?.systemId || "witness-guard",
      operation: "tool_call_blocked",
      subjectId: agent,
      actionMetadata: { toolName: tool },
      summary: `Rogue agent breakout blocked: ${reason}`,
      at: new Date().toISOString(),
      traceId: `sim-${Date.now()}`,
      security: {
        riskScore: 100,
        sessionTrust: "hostile",
        findings: [
          { severity: "critical", rule: "containment.defense_evasion", description: reason, owasp: "LLM06", atlas: "AML.T0040" }
        ]
      },
      seal: { seq, prevHash, hash: "" }
    };
    block.seal.hash = await entryHash(block);
    state.chain.push(block);
    state.bySeq.set(seq, block);
    toast("🚨 ROGUE AGENT CONTAINED", `${agent} attempted defense evasion! Tool call blocked & agent frozen instantly.`, "crit", () => openDetail(seq));
    runBrowserVerify();
    render();
  }

  async function freeze(agent) {
    if (!allowed("approver", "freeze agents")) return;
    const reason = await modal({
      title: `Freeze ${agent}?`,
      text: "Every tool call this agent makes will be refused until someone unfreezes it. The freeze and your reason are sealed into the evidence record.",
      fieldLabel: "Reason", fieldValue: "Frozen by operator from the console", fieldRequired: true, confirmLabel: "Freeze agent", danger: true,
    });
    if (!reason) return;
    if (state.sample) {
      if (!state.sampleFrozen) state.sampleFrozen = new Set();
      state.sampleFrozen.add(agent);
      const prevHash = state.chain.length ? state.chain[state.chain.length - 1].seal.hash : "genesis";
      const seq = state.chain.length ? state.chain[state.chain.length - 1].seal.seq + 1 : 0;
      const block = {
        tenantId: state.policy?.tenantId || "pegbit-prod",
        systemId: state.policy?.systemId || "witness-guard",
        operation: "agent_frozen",
        subjectId: agent,
        summary: `Agent ${agent} frozen: ${reason}`,
        at: new Date().toISOString(),
        traceId: `sim-${Date.now()}`,
        security: { riskScore: 95, sessionTrust: "untrusted", findings: [{ severity: "critical", rule: "containment.operator_freeze", description: reason }] },
        seal: { seq, prevHash, hash: "" }
      };
      block.seal.hash = await entryHash(block);
      state.chain.push(block);
      state.bySeq.set(seq, block);
      toast(`${agent} frozen`, "Its next tool call will be blocked. Event sealed into evidence chain.", "crit");
      runBrowserVerify();
      render();
      return;
    }
    try {
      await post(`/api/agents/${encodeURIComponent(agent)}/freeze`, { reason });
      await refreshStatus();
      toast(`${agent} frozen`, "Its next tool call will be blocked.", "crit");
      render();
    } catch (err) { toast("Could not freeze the agent", err.message, "crit"); }
  }

  async function unfreeze(agent) {
    if (!allowed("operator", "unfreeze agents")) return;
    const named = keyName();
    const who = named
      ? (await modal({ title: `Unfreeze ${agent}?`, text: `The agent will be able to act again under its normal policy. This is sealed as ${named}.`, confirmLabel: "Unfreeze" })) && named
      : await modal({
        title: `Unfreeze ${agent}?`,
        text: "The agent will be able to act again under its normal policy. Your ID is sealed into the evidence record.",
        fieldLabel: "Your ID", fieldValue: state.approver, fieldRequired: true, confirmLabel: "Unfreeze",
      });
    if (!who) return;
    if (!named) rememberApprover(who);
    if (state.sample) {
      if (state.sampleFrozen) state.sampleFrozen.delete(agent);
      const prevHash = state.chain.length ? state.chain[state.chain.length - 1].seal.hash : "genesis";
      const seq = state.chain.length ? state.chain[state.chain.length - 1].seal.seq + 1 : 0;
      const block = {
        tenantId: state.policy?.tenantId || "pegbit-prod",
        systemId: state.policy?.systemId || "witness-guard",
        operation: "agent_unfrozen",
        subjectId: agent,
        summary: `Agent ${agent} unfrozen by ${who}`,
        at: new Date().toISOString(),
        traceId: `sim-${Date.now()}`,
        seal: { seq, prevHash, hash: "" }
      };
      block.seal.hash = await entryHash(block);
      state.chain.push(block);
      state.bySeq.set(seq, block);
      toast(`${agent} released`, `Unfrozen by ${who}. Event sealed into evidence.`, "ok");
      runBrowserVerify();
      render();
      return;
    }
    try {
      await post(`/api/agents/${encodeURIComponent(agent)}/unfreeze`, { operatorId: who });
      await refreshStatus();
      toast(`${agent} released`, `Unfrozen by ${who}.`, "ok");
      render();
    } catch (err) { toast("Could not unfreeze the agent", err.message, "crit"); }
  }

  function rememberApprover(id) { state.approver = id; save("witness.approver", id); }

  // What this key may do. The server enforces it; the console explains it.
  const ROLE_RANK = { auditor: 1, approver: 2, operator: 3, admin: 4 };
  const ROLE_NAME = { auditor: "Auditor (read-only)", approver: "Approver", operator: "Operator", admin: "Administrator" };
  function myWorkspace() { return state.workspaces.find((w) => w.id === state.workspace); }
  function myRole() { return myWorkspace()?.role ?? "admin"; }
  function keyName() { return myWorkspace()?.keyName; }
  function can(need) { return (ROLE_RANK[myRole()] ?? 4) >= ROLE_RANK[need]; }
  function allowed(need, action) {
    if (can(need)) return true;
    toast("Your key cannot do this", `You are signed in as ${ROLE_NAME[myRole()] ?? myRole()}. Ask someone with ${need === "operator" ? "an operator" : "an approver"} key to ${action}.`, "warn");
    return false;
  }

  async function decide(approval, approved) {
    if (!requireLive() || !allowed("approver", "approve or deny actions")) return;
    let who = keyName() || state.approver;
    if (!who) {
      who = await modal({ title: "Who is deciding?", text: "Every approval is sealed with the name of the person who made it.", fieldLabel: "Your ID or email", fieldRequired: true, confirmLabel: "Continue" });
      if (!who) return;
      rememberApprover(who);
    }
    if (!approved) {
      const ok = await modal({ title: `Deny ${approval.tool}?`, text: `${approval.agentId} will be told the action was refused. Your decision is sealed as ${who}.`, confirmLabel: "Deny action", danger: true });
      if (!ok) return;
    }
    if (state.sample) {
      state.approvals.delete(approval.id);
      const prevHash = state.chain.length ? state.chain[state.chain.length - 1].seal.hash : "genesis";
      const seq = state.chain.length ? state.chain[state.chain.length - 1].seal.seq + 1 : 0;
      const block = {
        tenantId: state.policy?.tenantId || "pegbit-prod",
        systemId: state.policy?.systemId || "witness-guard",
        operation: approved ? "tool_call_authorized" : "tool_call_blocked",
        subjectId: approval.agentId,
        actionMetadata: { toolName: approval.tool, humanApproval: { approverId: who, approvedAt: new Date().toISOString() } },
        summary: approved ? `Tool call ${approval.tool} approved by ${who}` : `Tool call ${approval.tool} denied by ${who}`,
        at: new Date().toISOString(),
        traceId: `sim-${Date.now()}`,
        security: approved ? { riskScore: 15, sessionTrust: "trusted" } : { riskScore: 85, findings: [{ severity: "high", rule: "enforcement.approval_required", description: `Approval refused by ${who}` }] },
        seal: { seq, prevHash, hash: "" }
      };
      block.seal.hash = await entryHash(block);
      state.chain.push(block);
      state.bySeq.set(seq, block);
      toast(approved ? "Approved" : "Denied", `${approval.tool} for ${approval.agentId}, sealed as ${who}.`, approved ? "ok" : "warn");
      runBrowserVerify();
      render();
      return;
    }
    try {
      const r = await post(`/api/approvals/${encodeURIComponent(approval.id)}`, { approved, approverId: who });
      if (r.done === false) {
        state.approvals.set(approval.id, { ...approval, approvedBy: [...(approval.approvedBy || []), who] });
        toast("Your approval is recorded", `${approval.tool} needs ${r.waitingFor} more person to approve before it runs.`, "ok");
      } else {
        state.approvals.delete(approval.id);
        toast(approved ? "Approved" : "Denied", `${approval.tool} for ${approval.agentId}, recorded as ${who}.`, approved ? "ok" : "warn");
      }
      render();
    } catch (err) { toast("Could not record the decision", err.message, "crit"); }
  }

  async function anchorNow() {
    if (!requireLive() || !allowed("operator", "timestamp entries")) return;
    try {
      const r = await post("/api/anchor");
      if (!r.anchor) toast("Nothing new to anchor", "Every entry is already timestamped.", "ok");
    } catch (err) { toast("Anchoring failed", err.message, "crit"); }
  }

  async function serverVerify() {
    if (state.sample) { await runBrowserVerify(); return; }
    try {
      state.verify = await api("/api/verify");
      await runBrowserVerify();
      toast(state.verify.ok ? "Evidence verified" : "Verification failed", state.verify.ok ? `${state.verify.chain.totalEntries} entries and ${state.verify.anchors.length} timestamp anchor(s) are consistent.` : "See Integrity for details.", state.verify.ok ? "ok" : "crit");
      render();
    } catch (err) { toast("Verification could not run", err.message, "crit"); }
  }

  async function testAlerts() {
    if (!requireLive()) return;
    try {
      const { results } = await post("/api/alerts/test");
      state.alertTest = { at: new Date().toISOString(), results };
      const failed = results.filter((r) => !r.ok).length;
      toast(failed ? "Some destinations failed" : "Test alert delivered", failed ? `${failed} of ${results.length} failed.` : `${results.length} destination(s) received it.`, failed ? "warn" : "ok");
      render();
    } catch (err) { toast("Could not send the test alert", err.message, "crit"); }
  }

  async function downloadReport() {
    if (!requireLive()) return;
    try {
      const res = await fetch(`${API}/api/report.pdf${wsQuery()}`, { credentials: "same-origin" });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `Server returned ${res.status}`);
      const url = URL.createObjectURL(await res.blob());
      const a = h("a", { href: url, download: `witness-auditor-report-${state.workspace || "default"}-${new Date().toISOString().slice(0, 10)}.pdf` });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      toast("Auditor report ready", "The PDF covers evidence integrity, security events, approvals, containment and policy history.", "ok");
    } catch (err) {
      toast("Could not build the report", err.message, "crit");
    }
  }

  /** The policy as it is edited: the server's view without derived fields. Decoy values never reach the browser. */
  function editablePolicy(p) {
    const out = { tenantId: p.tenantId, systemId: p.systemId, mode: p.mode ?? "enforce", tools: p.tools, agents: p.agents, untrustedSensitiveAction: p.untrustedSensitiveAction,
      escalation: p.escalation, baseline: p.baseline };
    if (p.defaultTool) out.defaultTool = p.defaultTool;
    if (p.customProtectedResources?.length) out.protectedResources = p.customProtectedResources;
    if (p.personalDataLocations?.length) out.personalDataLocations = p.personalDataLocations;
    return out;
  }

  async function loadPolicyHistory() {
    state.policyHistory = [];
    try { state.policyHistory = (await api("/api/policy/history")).versions || []; } catch { /* shown as empty */ }
    render();
  }

  function editPolicy() {
    if (!requireLive() || !state.policy || !allowed("operator", "change the policy")) return;
    const scrim = h("div", { class: "scrim top" });
    const area = h("textarea", { class: "input mono", id: "policy-json", spellcheck: "false", style: "width:100%;min-height:340px;font-size:12px;line-height:1.5;resize:vertical" });
    area.value = JSON.stringify(editablePolicy(state.policy), null, 2);
    const actor = h("input", { class: "input", id: "policy-actor", value: keyName() || state.approver, ...(keyName() ? { readonly: "readonly" } : {}), autocomplete: "off", placeholder: "e.g. jane.doe@bank.com" });
    const reason = h("input", { class: "input", id: "policy-reason", autocomplete: "off", placeholder: "e.g. Allow the analyst to send reports to the audit mailbox" });
    const err = h("div", { class: "error-text", role: "alert", style: "white-space:pre-wrap" });
    const saveBtn = h("button", { class: "btn primary" }, "Save as new version");
    const close = () => { scrim.remove(); box.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    saveBtn.addEventListener("click", async () => {
      err.textContent = "";
      let policy;
      try { policy = JSON.parse(area.value); } catch (e) { err.textContent = `The policy is not valid JSON: ${e.message}`; area.focus(); return; }
      if (!actor.value.trim()) { err.textContent = "Your name is required: it is sealed with the change."; actor.focus(); return; }
      if (!reason.value.trim()) { err.textContent = "A reason is required: auditors will read it."; reason.focus(); return; }
      saveBtn.disabled = true;
      try {
        const r = await api("/api/policy", { method: "PUT", body: JSON.stringify({ policy, actor: actor.value.trim(), reason: reason.value.trim() }) });
        rememberApprover(actor.value.trim());
        state.policy = r.policy;
        state.policyHistory = null;
        close();
        toast(`Policy version ${r.policy.version} is live`, "Agents are checked against it from now on. The change is sealed in the evidence.", "ok");
        render();
      } catch (e) {
        err.textContent = e.body?.errors ? e.body.errors.join("\n") : e.message;
        saveBtn.disabled = false;
      }
    });
    const box = h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-labelledby": "policy-title", style: "width:min(820px,calc(100vw - 32px))" },
      h("div", { class: "modal-body" },
        h("h2", { id: "policy-title" }, `Edit policy (now version ${state.policy.version ?? 1})`),
        h("p", null, "Changes apply to agents immediately and are kept as a new version. Every version, who made it and why, is sealed in the evidence. Decoy credentials are kept as they are and never shown here."),
        h("label", { for: "policy-json" }, "Policy", area),
        h("div", { class: "grid halves", style: "gap:12px;margin-top:12px" },
          h("label", { for: "policy-actor" }, "Your name or email", actor),
          h("label", { for: "policy-reason" }, "Reason for the change", reason)),
        err),
      h("div", { class: "modal-foot" },
        h("button", { class: "btn ghost", onclick: close }, "Cancel"),
        saveBtn));
    scrim.addEventListener("click", close);
    document.addEventListener("keydown", onKey);
    document.body.append(scrim, box);
    area.focus();
  }

  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportEvidence() {
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    download(`witness-evidence-${stamp}.jsonl`, state.chain.map((e) => JSON.stringify(e)).join("\n") + "\n", "application/x-ndjson");
    if (state.anchors.length) download(`witness-anchors-${stamp}.jsonl`, state.anchors.map((a) => JSON.stringify(a)).join("\n") + "\n", "application/x-ndjson");
    toast("Evidence exported", "Verify the files offline with the Witness verifier.", "ok");
  }

  // ── Shell & routing ───────────────────────────────────────────────────────

  const ROUTES = [
    { id: "overview", label: "Overview", icon: "overview" },
    { id: "activity", label: "Activity", icon: "activity" },
    { id: "approvals", label: "Approvals", icon: "approval" },
    { id: "review", label: "Review & tune", icon: "eye" },
    { id: "privacy", label: "Personal data", icon: "lock" },
    { id: "agents", label: "Agents", icon: "agents" },
    { id: "integrity", label: "Evidence & integrity", icon: "integrity" },
    { id: "settings", label: "Policy & integrations", icon: "settings" },
  ];

  function go(route, params) {
    if (params) Object.assign(state.filters, params);
    location.hash = `#${route}`;
  }

  function readRoute() {
    const id = location.hash.replace(/^#\/?/, "") || "overview";
    state.route = ROUTES.some((r) => r.id === id) ? id : "overview";
  }

  let shellBuilt = false;
  function ensureShell() {
    if (shellBuilt) return;
    shellBuilt = true;
    const app = document.getElementById("app");
    clear(app);
    app.append(
      h("div", { class: "shell", id: "shell" },
        h("aside", { class: "sidebar", id: "sidebar", "aria-label": "Main navigation" }),
        h("div", { class: "main", onclick: (ev) => {
          // On phones, a tap outside the open menu closes it.
          const shell = document.getElementById("shell");
          if (shell.classList.contains("nav-open") && !ev.target.closest(".menu-btn")) shell.classList.remove("nav-open");
        } },
          h("header", { class: "topbar", id: "topbar" }),
          h("main", { class: "page", id: "page", tabindex: "-1" }))));
  }

  function renderChrome() {
    if (!shellBuilt) return;
    renderSidebar();
    renderTopbar();
  }

  function renderSidebar() {
    const side = document.getElementById("sidebar");
    clear(side);
    const frozen = frozenAgents().size;
    const c = counts();
    const pending = state.approvals.size;
    side.append(
      h("div", { class: "brand" },
        h("div", { class: "brand-mark" }, icon("shieldCheck")),
        h("div", null, h("div", { class: "brand-name" }, "PegBit Witness"), h("div", { class: "brand-sub" }, "AI action assurance"))),
      state.workspaces.length > 1 ? h("div", { class: "tenant" },
        h("label", { class: "tenant-label", for: "workspace-switch" }, "Workspace"),
        h("select", { class: "input", id: "workspace-switch", style: "width:100%;margin-top:6px", onchange: (ev) => switchWorkspace(ev.target.value) },
          state.workspaces.map((w) => h("option", { value: w.id, selected: w.id === state.workspace ? "selected" : null }, w.name || w.id)))) : "",
      h("div", { class: "tenant" },
        h("div", { class: "tenant-label" }, state.sample ? "Sample evidence" : "Tenant"),
        h("div", { class: "tenant-name" }, state.policy?.tenantId ?? state.chain[0]?.tenantId ?? "—"),
        h("div", { class: "tenant-sys" }, state.policy?.systemId ?? state.chain[0]?.systemId ?? ""),
        state.authRequired && !state.sample ? h("div", { class: "tenant-sys" }, `Signed in as ${ROLE_NAME[myRole()] ?? myRole()}${keyName() ? ` · ${keyName()}` : ""}`) : ""),
      h("nav", { class: "nav" },
        ROUTES.map((r) => {
          let badge = null;
          if (r.id === "approvals" && pending) badge = h("span", { class: "count warn" }, pending);
          if (r.id === "agents" && frozen) badge = h("span", { class: "count crit" }, frozen);
          if (r.id === "activity" && c.blocked + c.injections) badge = h("span", { class: "count" }, c.blocked + c.injections);
          return h("a", { href: `#${r.id}`, "aria-current": state.route === r.id ? "page" : null, onclick: () => document.getElementById("shell").classList.remove("nav-open") },
            icon(r.icon), r.label, badge);
        })),
      h("div", { class: "sidebar-foot" },
        h("div", { class: "conn" },
          h("span", { class: `dot ${state.sample ? "warn" : state.connected ? "live" : "crit"}` }),
          state.sample ? "Viewing sample evidence" : state.connected ? "Live · connected" : "Reconnecting…"),
        h("div", { class: "conn" },
          h("span", { class: `dot ${state.clientVerify ? (state.clientVerify.ok ? "live" : "crit") : ""}`, style: "animation:none" }),
          state.clientVerify ? (state.clientVerify.ok ? `Chain verified in browser` : "Chain verification failed") : "Verifying chain…"),
        state.status?.version ? h("div", { class: "conn", style: "opacity:.7" }, `Witness ${state.status.version}`) : null,
        h("div", { class: "conn", style: "opacity:.5;font-size:10px;margin-top:2px" }, "© 2026 PegBit Technologies LTD")));
  }

  function renderTopbar() {
    const top = document.getElementById("topbar");
    clear(top);
    const route = ROUTES.find((r) => r.id === state.route);
    const dark = document.documentElement.dataset.theme !== "light";
    append(top, [
      h("button", { class: "icon-btn menu-btn", "aria-label": "Open navigation", onclick: () => document.getElementById("shell").classList.toggle("nav-open") }, icon("menu")),
      h("div", { class: "crumbs" }, h("span", null, "Witness"), h("span", null, "/"), h("strong", null, route.label)),
      h("div", { class: "topbar-spacer" }),
      h("button", { class: "search-btn", onclick: openPalette, "aria-label": "Search and commands" },
        icon("search"), h("span", { class: "label" }, "Search events, agents, actions…"), h("kbd", null, navigator.platform.includes("Mac") ? "⌘K" : "Ctrl K")),
      h("button", { class: "icon-btn", "aria-label": dark ? "Switch to light theme" : "Switch to dark theme", title: "Toggle theme", onclick: toggleTheme }, icon(dark ? "sun" : "moon")),
      state.authRequired ? h("button", { class: "icon-btn", "aria-label": "Sign out", title: "Sign out", onclick: signOut }, icon("logout")) : null]);
  }

  function toggleTheme() {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    save("witness.theme", next);
    render();
  }

  async function signOut() {
    await fetch(`${API}/api/session`, { method: "DELETE", credentials: "same-origin" }).catch(() => {});
    if (source) source.close();
    renderSignIn();
  }

  function render() {
    if (!shellBuilt) return;
    renderChrome();
    const page = document.getElementById("page");
    const scroll = window.scrollY;
    const focusId = document.activeElement?.id;
    clear(page);
    const view = { overview: viewOverview, activity: viewActivity, approvals: viewApprovals, review: viewReview, privacy: viewPrivacy, agents: viewAgents, integrity: viewIntegrity, settings: viewSettings }[state.route];
    if (state.sample) {
      page.append(h("div", { class: "banner", style: "border-color:var(--accent-strong);background:var(--accent-soft);align-items:center;flex-wrap:wrap;gap:12px" },
        icon("shieldCheck"),
        h("span", { style: "flex:1 1 280px" },
          h("strong", { style: "color:var(--accent)" }, "Interactive Evaluation Sandbox: "),
          "You are exploring the live Witness Console with recorded enterprise audit chains. Click any event to inspect cryptographic proofs, freeze/unfreeze agents, or test containment."
        ),
        h("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
          h("button", { class: "btn sm danger", onclick: simulateRogueBreakout }, icon("alert"), "Simulate Rogue Breakout"),
          h("button", { class: "btn sm", onclick: exportEvidence }, icon("download"), "Export Evidence")
        )
      ));
    }
    page.append(view());
    if (focusId) { const el = document.getElementById(focusId); if (el) { el.focus(); if (el.setSelectionRange && el.value) el.setSelectionRange(el.value.length, el.value.length); } }
    window.scrollTo(0, scroll);
    if (state.selectedSeq != null) renderDrawer();
  }

  // ── Shared pieces ─────────────────────────────────────────────────────────

  function pageHead(title, sub, actions) {
    return h("div", { class: "page-head" },
      h("div", null, h("h1", { class: "page-title" }, title), sub ? h("p", { class: "page-sub" }, sub) : null),
      actions ? h("div", { class: "page-actions" }, actions) : null);
  }

  function decisionChip(d) {
    if (!d.decision) return null;
    const cls = d.level === "crit" ? "crit" : d.level === "warn" ? "warn" : d.level === "ok" ? "ok" : "";
    return h("span", { class: `chip ${cls}` }, h("span", { class: "dot" }), d.decision);
  }

  function eventRow(e) {
    const d = describe(e);
    const meta = [d.agent, e.operation.startsWith("model") ? e.model : null].filter(Boolean);
    return h("button", { class: `event ${d.level}`, onclick: () => openDetail(e.seal.seq), "aria-label": `${d.title}, ${d.agent}, ${ago(e.at)}` },
      h("span", { class: "stripe" }),
      h("span", { class: "ev-icon" }, icon(d.icon)),
      h("span", { style: "min-width:0" },
        h("div", { class: "ev-title" }, d.title),
        h("div", { class: "ev-meta" }, meta.join(" · "), d.top && d.level === "crit" ? ` · ${d.top.description}` : "")),
      h("span", { class: "ev-side" }, decisionChip(d), h("span", { class: "num", dataset: { ago: e.at } }, ago(e.at))));
  }

  function empty(iconName, title, text, action) {
    return h("div", { class: "empty" }, icon(iconName), h("b", null, title), text ? h("span", null, text) : null, action || null);
  }

  function copyable(value, label) {
    return h("span", { class: "copy" },
      h("code", { title: value }, value),
      h("button", { "aria-label": `Copy ${label}`, title: "Copy", onclick: async (ev) => {
        ev.stopPropagation();
        try { await navigator.clipboard.writeText(value); toast("Copied", label, "ok"); } catch { toast("Copy failed", "Select the text and copy it manually.", "warn"); }
      } }, icon("copy")));
  }

  function sparkline(values, color) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", "spark");
    svg.setAttribute("viewBox", "0 0 96 30");
    svg.setAttribute("preserveAspectRatio", "none");
    const max = Math.max(1, ...values);
    const pts = values.map((v, i) => [values.length > 1 ? (i / (values.length - 1)) * 96 : 48, 27 - (v / max) * 24]);
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    const area = document.createElementNS(SVG, "path");
    area.setAttribute("d", `${line} L96,30 L0,30 Z`);
    area.setAttribute("fill", color);
    area.setAttribute("opacity", "0.14");
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", line);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", color);
    path.setAttribute("stroke-width", "1.6");
    path.setAttribute("vector-effect", "non-scaling-stroke");
    svg.append(area, path);
    return svg;
  }

  function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

  /** Buckets sealed decisions over time for the activity chart and sparklines. */
  function buckets(n) {
    const events = state.chain;
    if (!events.length) return { edges: [], rows: [] };
    // Span the recorded activity, not up to "now": idle time would squeeze the bars to one side.
    const start = Date.parse(events[0].at);
    const last = Date.parse(events[events.length - 1].at);
    const span = Math.max(60000, (last - start) * 1.04 + 1);
    const size = span / n;
    const rows = Array.from({ length: n }, () => ({ allowed: 0, review: 0, blocked: 0, total: 0 }));
    for (const e of events) {
      const i = Math.min(n - 1, Math.floor((Date.parse(e.at) - start) / size));
      rows[i].total++;
      if (e.operation === "tool_call_authorized") rows[i].allowed++;
      if (e.operation === "approval_requested") rows[i].review++;
      if (e.operation === "tool_call_blocked" || (e.operation === "content_ingested" && e.outcome === "flagged")) rows[i].blocked++;
    }
    return { start, size, rows };
  }

  function activityChart() {
    const { rows, start, size } = buckets(28);
    const W = 760, H = 190, pad = { l: 28, r: 8, t: 10, b: 24 };
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", "chart");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Decisions over time: allowed, needed approval, and blocked or flagged");
    if (!rows.length) return svg;
    const max = Math.max(1, ...rows.map((r) => r.allowed + r.review + r.blocked));
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const bw = iw / rows.length;
    const y = (v) => pad.t + ih - (v / max) * ih;
    const grid = cssVar("--border"), txt = cssVar("--text-3");
    for (const g of [0, 0.5, 1]) {
      const v = Math.round(max * g);
      const line = document.createElementNS(SVG, "line");
      line.setAttribute("x1", pad.l); line.setAttribute("x2", W - pad.r);
      line.setAttribute("y1", y(v)); line.setAttribute("y2", y(v));
      line.setAttribute("stroke", grid); line.setAttribute("stroke-dasharray", g ? "3 4" : "0");
      const t = document.createElementNS(SVG, "text");
      t.setAttribute("x", pad.l - 6); t.setAttribute("y", y(v) + 3.5);
      t.setAttribute("text-anchor", "end"); t.setAttribute("font-size", "10"); t.setAttribute("fill", txt);
      t.textContent = String(v);
      svg.append(line, t);
    }
    const colors = { allowed: cssVar("--ok"), review: cssVar("--warn"), blocked: cssVar("--crit") };
    rows.forEach((r, i) => {
      let acc = 0;
      for (const key of ["allowed", "review", "blocked"]) {
        if (!r[key]) continue;
        const rect = document.createElementNS(SVG, "rect");
        const x = pad.l + i * bw + bw * 0.18;
        rect.setAttribute("x", x.toFixed(1));
        rect.setAttribute("width", (bw * 0.64).toFixed(1));
        rect.setAttribute("y", y(acc + r[key]).toFixed(1));
        rect.setAttribute("height", Math.max(1.5, y(acc) - y(acc + r[key])).toFixed(1));
        rect.setAttribute("rx", "2");
        rect.setAttribute("fill", colors[key]);
        const title = document.createElementNS(SVG, "title");
        title.textContent = `${clock(new Date(start + i * size).toISOString())}: ${r[key]} ${key === "review" ? "needed approval" : key}`;
        rect.append(title);
        svg.append(rect);
        acc += r[key];
      }
    });
    for (const i of [0, Math.floor(rows.length / 2), rows.length - 1]) {
      const t = document.createElementNS(SVG, "text");
      t.setAttribute("x", (pad.l + i * bw + bw / 2).toFixed(1));
      t.setAttribute("y", H - 6);
      t.setAttribute("text-anchor", i === 0 ? "start" : i === rows.length - 1 ? "end" : "middle");
      t.setAttribute("font-size", "10"); t.setAttribute("fill", txt);
      t.textContent = new Date(start + i * size).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
      svg.append(t);
    }
    return svg;
  }

  // ── Overview ──────────────────────────────────────────────────────────────

  function protection() {
    const v = state.clientVerify;
    const frozen = frozenAgents();
    const pending = state.approvals.size;
    if (v && !v.ok) return { level: "crit", icon: "shieldX", title: "Evidence integrity failure", text: v.reason };
    if (state.policy?.mode === "watch") {
      const would = state.chain.filter((e) => e.security?.watchOnly).length;
      return { level: "warn", icon: "eye", title: "Watch-only mode", text: `Witness records what it would stop but lets agents act${would ? ` (${would} action${would > 1 ? "s" : ""} would have been stopped so far)` : ""}. A manual freeze still works. Switch to enforce under Policy & integrations.` };
    }
    if (pending || frozen.size) {
      const bits = [];
      if (pending) bits.push(`${pending} action${pending > 1 ? "s" : ""} waiting for a person`);
      if (frozen.size) bits.push(`${frozen.size} agent${frozen.size > 1 ? "s" : ""} frozen`);
      return { level: "warn", icon: "shield", title: "Protected · attention needed", text: `${bits.join(" and ")}. Nothing unsafe has run.` };
    }
    return { level: "ok", icon: "shieldCheck", title: "Protected", text: "Every agent action is being decided, recorded and sealed." };
  }

  function viewOverview() {
    const c = counts();
    const p = protection();
    const b = buckets(14).rows;
    const lastAnchor = state.anchors[state.anchors.length - 1];
    // Decisions people act on; model traffic and routine reads stay on the Activity page.
    const significant = (e) => e.operation.startsWith("tool_call_") || e.operation.startsWith("agent_") || e.operation === "approval_requested" || (e.operation === "content_ingested" && e.outcome === "flagged");
    const recent = state.chain.filter(significant).slice(-9).reverse();
    const threats = state.chain.filter((e) => describe(e).level === "crit").slice(-4).reverse();
    const frozen = frozenAgents();
    const anchored = anchoredCount();
    const gateway = state.status?.proxy;

    return h("div", null,
      pageHead("Overview", `Live view of what your AI agents are doing, what Witness stopped, and the state of the evidence.`,
        [h("button", { class: "btn", onclick: () => go("activity") }, icon("activity"), "All activity"),
         h("button", { class: "btn primary", onclick: exportEvidence, disabled: !state.chain.length }, icon("download"), "Export evidence")]),

      h("section", { class: `status-bar ${p.level === "ok" ? "" : p.level}`, "aria-label": "Protection status" },
        h("div", { class: "status-icon" }, icon(p.icon)),
        h("div", { class: "status-main" }, h("div", { class: "status-title" }, p.title), h("div", { class: "status-text" }, p.text)),
        h("div", { class: "status-facts" },
          fact("Gateway", gateway ? (gateway.failMode === "closed" ? "Fail-closed" : "Fail-open") : state.sample ? "Sample" : "SDK only"),
          fact("Chain", state.clientVerify ? (state.clientVerify.ok ? `${nf.format(state.chain.length)} verified` : "Broken") : "Checking…", state.clientVerify?.ok ? "ok" : state.clientVerify ? "crit" : ""),
          fact("Last timestamp", lastAnchor ? `${ago(lastAnchor.receipt.anchoredAt)} · ${tsaShort(lastAnchor)}` : "Not yet"),
          fact("Alerts to", state.status?.alertDestinations?.length ? state.status.alertDestinations.join(", ") : "—"))),

      h("div", { class: "grid kpis", style: "margin-bottom:16px" },
        kpi("Actions recorded", nf.format(state.chain.length), "activity", "", `${nf.format(state.chain.filter((e) => e.operation === "tool_call_authorized").length)} tool calls allowed`, sparkline(b.map((r) => r.total), cssVar("--accent"))),
        kpi("Threats stopped", nf.format(c.blocked + c.injections), "shield", c.blocked + c.injections ? "crit" : "", `${c.blocked} blocked · ${c.injections} injection${c.injections === 1 ? "" : "s"} found`, sparkline(b.map((r) => r.blocked), cssVar("--crit")), () => go("activity", { kind: "threats" })),
        kpi("Waiting for a person", nf.format(state.approvals.size), "hand", state.approvals.size ? "warn" : "", `${c.approved} approved · ${c.denied} denied so far`, null, () => go("approvals")),
        kpi("Evidence timestamped", state.chain.length ? `${Math.round((anchored / state.chain.length) * 100)}%` : "—", "anchor", anchored && anchored === state.chain.length ? "ok" : "", `${state.anchors.length} public anchor${state.anchors.length === 1 ? "" : "s"} · next within ${state.policy?.anchorIntervalSec ?? 60}s`, null, () => go("integrity"))),

      h("div", { class: "grid split" },
        h("div", { class: "stack" },
          h("section", { class: "card" },
            h("div", { class: "card-head" },
              h("div", null, h("h2", { class: "card-title" }, "Decisions over time"), h("div", { class: "card-sub" }, "Every tool call is decided before it runs")),
              h("div", { class: "legend" },
                h("span", null, h("i", { style: `background:${cssVar("--ok")}` }), "Allowed"),
                h("span", null, h("i", { style: `background:${cssVar("--warn")}` }), "Needed approval"),
                h("span", null, h("i", { style: `background:${cssVar("--crit")}` }), "Blocked or flagged"))),
            h("div", { class: "card-body" }, state.chain.length ? activityChart() : empty("activity", "No activity yet", "Point an agent at the Witness gateway to see decisions here."))),
          h("section", { class: "card" },
            h("div", { class: "card-head" },
              h("div", null, h("h2", { class: "card-title" }, "Live decisions"), h("div", { class: "card-sub" }, "Newest first · click any event for the evidence")),
              h("button", { class: "btn sm ghost", onclick: () => go("activity") }, "View all")),
            h("div", { class: "card-body", style: "padding:8px 0 4px" },
              recent.length ? h("div", { class: "feed" }, recent.map(eventRow)) : empty("activity", "Waiting for the first event")))),

        h("div", { class: "stack" },
          h("section", { class: "card" },
            h("div", { class: "card-head" }, h("h2", { class: "card-title" }, "Needs attention")),
            h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:10px" },
              [...state.approvals.values()].map((a) =>
                h("div", { class: "approval", style: "padding:12px;grid-template-columns:1fr" },
                  h("div", null,
                    h("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:4px" }, h("span", { class: "chip warn" }, h("span", { class: "dot" }), "Approval"), h("span", { class: "muted", style: "font-size:12px", dataset: { countdown: a.id } }, countdown(a))),
                    h("b", null, `${a.agentId} → ${a.tool}`),
                    h("div", { class: "muted", style: "font-size:12.5px;margin:2px 0 10px" }, a.reasons[0] ?? ""),
                    h("div", { style: "display:flex;gap:8px" },
                      h("button", { class: "btn sm ok", onclick: () => decide(a, true) }, "Approve"),
                      h("button", { class: "btn sm danger", onclick: () => decide(a, false) }, "Deny"),
                      h("button", { class: "btn sm ghost", onclick: () => go("approvals") }, "Details"))))),
              [...frozen.entries()].map(([agent, reason]) =>
                h("div", { class: "finding crit" },
                  h("div", { style: "display:flex;justify-content:space-between;gap:8px;align-items:center" },
                    h("b", null, `${agent} is frozen`),
                    h("button", { class: "btn sm", onclick: () => unfreeze(agent) }, "Unfreeze")),
                  h("span", { class: "muted", style: "font-size:12.5px" }, reason))),
              !state.approvals.size && !frozen.size ? empty("check", "All clear", "No approvals waiting and no frozen agents.") : null)),

          h("section", { class: "card" },
            h("div", { class: "card-head" }, h("h2", { class: "card-title" }, "Recent threats"), h("button", { class: "btn sm ghost", onclick: () => go("activity", { kind: "threats" }) }, "View all")),
            h("div", { class: "card-body", style: "padding:8px 0 4px" },
              threats.length ? h("div", { class: "feed" }, threats.map(eventRow)) : empty("shieldCheck", "No threats detected"))),

          h("section", { class: "card" },
            h("div", { class: "card-head" }, h("h2", { class: "card-title" }, "Agents"), h("button", { class: "btn sm ghost", onclick: () => go("agents") }, "Manage")),
            h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:10px" },
              agentList().slice(0, 5).map((a) =>
                h("div", { style: "display:flex;align-items:center;gap:10px" },
                  h("div", { class: "avatar", style: `width:30px;height:30px;font-size:11.5px;${a.frozen ? `background:${cssVar("--crit-soft")};color:${cssVar("--crit")}` : ""}` }, initials(a.name)),
                  h("div", { style: "min-width:0;flex:1" }, h("div", { class: "agent-name" }, a.name), h("div", { class: "muted", style: "font-size:12px" }, a.lastSeen ? `Active ${ago(a.lastSeen)}` : "No activity yet")),
                  a.frozen ? h("span", { class: "chip crit" }, h("span", { class: "dot" }), "Frozen") : h("span", { class: "chip ok" }, h("span", { class: "dot" }), "Active")))))))
    );
  }

  function tsaShort(a) { return a.publicTsa ? (a.receipt.tsaAuthority.split(" ")[0] || "Public TSA") : "Local mock"; }
  function fact(label, value, level) {
    return h("div", { class: "fact" }, h("span", { class: "fact-label" }, label),
      h("span", { class: "fact-value" }, level ? h("span", { class: `sev ${level}` }) : null, value));
  }
  function kpi(label, value, iconName, level, foot, spark, onClick) {
    const el = h(onClick ? "button" : "div", { class: "card kpi", style: onClick ? "text-align:left;cursor:pointer;color:inherit" : null, onclick: onClick || null },
      h("div", { class: "kpi-top" }, h("span", { class: "kpi-label" }, label), h("span", { class: `kpi-icon ${level}` }, icon(iconName))),
      h("div", { class: "kpi-value" }, value),
      h("div", { class: "kpi-foot" }, h("span", null, foot), spark));
    return el;
  }
  function countdown(a) {
    const s = Math.max(0, Math.round((Date.parse(a.expiresAt) - Date.now()) / 1000));
    return s ? `refused automatically in ${s}s` : "timing out…";
  }

  // ── Activity ──────────────────────────────────────────────────────────────

  const PAGE_SIZE = 50;

  function filtered() {
    const f = state.filters;
    const q = f.q.trim().toLowerCase();
    return state.chain.filter((e) => {
      const d = describe(e);
      if (f.kind === "threats" && d.kind !== "threat") return false;
      if (f.kind === "approvals" && d.kind !== "approval") return false;
      if (f.kind === "tools" && !e.operation.startsWith("tool_")) return false;
      if (f.agent && e.subjectId !== f.agent) return false;
      if (f.session && e.traceId !== f.session) return false;
      if (q) {
        const hay = `${d.title} ${e.summary} ${e.subjectId} ${d.tool ?? ""} ${e.operation} ${e.traceId} ${e.seal.hash} #${e.seal.seq}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).reverse();
  }

  function columnPickerModal() {
    const colLabels = {
      sev: "Severity indicator",
      event: "Event & summary",
      agent: "Agent name",
      tool: "Tool name",
      decision: "Decision badge",
      time: "Timestamp",
      entry: "Entry #",
      hash: "SHA-256 seal hash"
    };
    const scrim = h("div", { class: "scrim top" });
    const close = () => { scrim.remove(); box.remove(); };
    const items = Object.entries(colLabels).map(([col, label]) => {
      const chk = h("input", { type: "checkbox", checked: state.columns[col] ? "checked" : null });
      chk.addEventListener("change", (ev) => {
        state.columns[col] = ev.target.checked;
        save("witness.columns", JSON.stringify(state.columns));
        render();
      });
      return h("label", { style: "display:flex;align-items:center;gap:10px;padding:6px 0;cursor:pointer;font-size:13px" },
        chk, h("span", null, label));
    });
    const box = h("div", { class: "modal", role: "dialog", "aria-modal": "true", style: "width:340px;max-width:calc(100vw - 32px)" },
      h("div", { class: "modal-body" },
        h("h2", null, "Customize Columns"),
        h("p", { class: "muted", style: "margin:0 0 12px;font-size:12.5px" }, "Choose the columns displayed in the evidence table:"),
        h("div", { style: "display:flex;flex-direction:column;gap:4px" }, items)),
      h("div", { class: "modal-foot" },
        h("button", { class: "btn primary", onclick: close }, "Done")));
    scrim.addEventListener("click", close);
    document.body.append(scrim, box);
  }

  function viewActivity() {
    const rows = filtered();
    const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages - 1);
    const pageRows = rows.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);
    const agents = [...new Set(state.chain.map((e) => e.subjectId))].sort();
    const kinds = [["all", "All"], ["threats", "Threats"], ["approvals", "Approvals"], ["tools", "Tool calls"]];

    return h("div", null,
      pageHead("Activity", "Every request, tool call, decision and approval, in order. Each row is a sealed evidence entry.",
        [h("button", { class: "btn", onclick: exportEvidence, disabled: !state.chain.length }, icon("download"), "Export")]),
      olderNote(),
      state.showActivityTimeline ? h("section", { class: "card", style: "margin-bottom:16px" },
        h("div", { class: "card-head" },
          h("div", null, h("h2", { class: "card-title" }, "Decision Timeline & Distribution"), h("div", { class: "card-sub" }, "Chronological distribution of allowed, approval-held, and blocked agent actions")),
          h("div", { class: "legend" },
            h("span", null, h("i", { style: `background:${cssVar("--ok")}` }), "Allowed"),
            h("span", null, h("i", { style: `background:${cssVar("--warn")}` }), "Needed approval"),
            h("span", null, h("i", { style: `background:${cssVar("--crit")}` }), "Blocked or flagged"))),
        h("div", { class: "card-body" }, state.chain.length ? activityChart() : empty("activity", "No activity yet"))) : null,
      h("section", { class: "card" },
        h("div", { class: "toolbar" },
          h("input", { class: "input grow", id: "activity-search", type: "search", placeholder: "Search by agent, tool, session, hash or #entry", value: state.filters.q, "aria-label": "Search activity",
            oninput: (ev) => { state.filters.q = ev.target.value; state.page = 0; render(); } }),
          h("div", { class: "seg", role: "group", "aria-label": "Filter by type" },
            kinds.map(([id, label]) => h("button", { "aria-pressed": state.filters.kind === id ? "true" : "false", onclick: () => { state.filters.kind = id; state.page = 0; render(); } }, label))),
          h("select", { class: "select", "aria-label": "Filter by agent", onchange: (ev) => { state.filters.agent = ev.target.value; state.page = 0; render(); } },
            h("option", { value: "" }, "All agents"),
            agents.map((a) => h("option", { value: a, selected: state.filters.agent === a }, a))),
          state.filters.session ? h("button", { class: "chip outline", style: "cursor:pointer", onclick: () => { state.filters.session = ""; render(); } }, `Session ${state.filters.session.slice(0, 18)} ✕`) : null,
          h("div", { style: "display:flex;gap:6px;margin-left:auto" },
            h("button", { class: `btn sm ${state.showActivityTimeline ? "primary" : "ghost"}`, onclick: () => { state.showActivityTimeline = !state.showActivityTimeline; save("witness.showActivityTimeline", String(state.showActivityTimeline)); render(); } }, icon("activity"), state.showActivityTimeline ? "Timeline on" : "Timeline off"),
            h("button", { class: "btn sm", onclick: columnPickerModal }, icon("settings"), "Columns ▾"))),
        rows.length ? h("div", { class: "table-wrap" },
          h("table", null,
            h("thead", null, h("tr", null,
              state.columns.sev ? h("th", { style: "width:20px;padding-right:0" }, "") : null,
              state.columns.event ? h("th", null, "Event") : null,
              state.columns.agent ? h("th", null, "Agent") : null,
              state.columns.tool ? h("th", null, "Tool") : null,
              state.columns.decision ? h("th", null, "Decision") : null,
              state.columns.time ? h("th", null, "Time") : null,
              state.columns.entry ? h("th", { style: "text-align:right" }, "Entry") : null,
              state.columns.hash ? h("th", { style: "text-align:right" }, "Seal Hash") : null)),
            h("tbody", null, pageRows.map((e) => {
              const d = describe(e);
              return h("tr", { onclick: () => openDetail(e.seal.seq), tabindex: "0", onkeydown: (ev) => { if (ev.key === "Enter") openDetail(e.seal.seq); } },
                state.columns.sev ? h("td", { style: "width:20px;padding-right:0" }, h("span", { class: `sev ${d.level}` })) : null,
                state.columns.event ? h("td", { class: "trunc" }, h("div", { style: "font-weight:550" }, d.title), h("div", { class: "muted", style: "font-size:12px;overflow:hidden;text-overflow:ellipsis" }, d.top ? d.top.description : e.summary)) : null,
                state.columns.agent ? h("td", null, e.subjectId) : null,
                state.columns.tool ? h("td", null, d.tool ? h("span", { class: "chip outline mono" }, d.tool) : h("span", { class: "muted" }, "—")) : null,
                state.columns.decision ? h("td", null, decisionChip(d) || h("span", { class: "muted" }, "Recorded")) : null,
                state.columns.time ? h("td", { class: "num", title: fullTime(e.at), style: "white-space:nowrap" }, clock(e.at)) : null,
                state.columns.entry ? h("td", { class: "mono muted", style: "text-align:right" }, `#${e.seal.seq}`) : null,
                state.columns.hash ? h("td", { class: "mono muted", style: "text-align:right;font-size:11px" }, short(e.seal.hash, 8)) : null);
            })))) : empty("search", "No events match", "Try clearing the filters."),
        h("div", { class: "pager" },
          h("span", { class: "num" }, rows.length ? `${state.page * PAGE_SIZE + 1}–${Math.min(rows.length, (state.page + 1) * PAGE_SIZE)} of ${nf.format(rows.length)}` : "0 events"),
          h("div", { style: "display:flex;gap:6px" },
            h("button", { class: "btn sm", disabled: state.page === 0, onclick: () => { state.page--; render(); } }, "Previous"),
            h("button", { class: "btn sm", disabled: state.page >= pages - 1, onclick: () => { state.page++; render(); } }, "Next")))));
  }

  // ── Detail drawer ─────────────────────────────────────────────────────────

  function openDetail(seq) {
    state.selectedSeq = seq;
    renderDrawer();
  }
  function closeDetail() {
    state.selectedSeq = null;
    document.getElementById("drawer")?.remove();
    document.getElementById("drawer-scrim")?.remove();
  }

  function renderDrawer() {
    document.getElementById("drawer")?.remove();
    document.getElementById("drawer-scrim")?.remove();
    const e = state.bySeq.get(state.selectedSeq);
    if (!e) return;
    const d = describe(e);
    const anchor = anchorFor(e.seal.seq);
    const verifyOut = h("span", { class: "muted", style: "font-size:12.5px" });
    const raw = h("pre", { class: "codebox", hidden: true }, JSON.stringify(e, null, 2));

    const scrim = h("div", { class: "scrim", id: "drawer-scrim", onclick: closeDetail });
    const drawer = h("aside", { class: "drawer", id: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": "drawer-title" },
      h("div", { class: "drawer-head" },
        h("div", { class: "ev-icon", style: `flex:none;width:38px;height:38px;${d.level === "crit" ? `background:${cssVar("--crit-soft")};color:${cssVar("--crit")}` : d.level === "warn" ? `background:${cssVar("--warn-soft")};color:${cssVar("--warn")}` : d.level === "ok" ? `background:${cssVar("--ok-soft")};color:${cssVar("--ok")}` : ""}` }, icon(d.icon)),
        h("div", { style: "min-width:0;flex:1" },
          h("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" }, decisionChip(d), h("span", { class: "muted mono" }, `Entry #${e.seal.seq}`)),
          h("h2", { id: "drawer-title" }, d.title),
          h("div", { class: "muted", style: "font-size:12.5px" }, fullTime(e.at))),
        h("button", { class: "icon-btn", "aria-label": "Close", onclick: closeDetail }, icon("close"))),
      h("div", { class: "drawer-body" },
        h("section", null, h("h3", { class: "section-label" }, "What happened"), h("p", { class: "story" }, d.story || e.summary)),

        d.findings.length ? h("section", null,
          h("h3", { class: "section-label" }, `Findings (${d.findings.length})`),
          h("div", { style: "display:flex;flex-direction:column;gap:8px" },
            d.findings.map((f) => h("div", { class: `finding ${f.severity === "critical" ? "crit" : f.severity}` },
              h("div", { style: "display:flex;gap:6px;flex-wrap:wrap;align-items:center" },
                h("span", { class: `chip ${f.severity === "critical" || f.severity === "high" ? "crit" : f.severity === "medium" ? "warn" : ""}` }, f.severity),
                f.owasp ? h("span", { class: "chip outline", title: "OWASP Top 10 for LLM Applications" }, `OWASP ${f.owasp}`) : null,
                f.atlas ? h("span", { class: "chip outline", title: "MITRE ATLAS technique" }, `ATLAS ${f.atlas}`) : null,
                h("span", { class: "muted mono", style: "font-size:11px" }, f.rule)),
              h("div", null, f.description),
              f.excerpt ? h("div", { class: "quote", title: "Matched text from the content (shown as plain text)" }, `“${f.excerpt}”`) : null)))) : null,

        h("section", null,
          h("h3", { class: "section-label" }, "Context"),
          h("dl", { class: "kv" },
            h("dt", null, "Agent"), h("dd", null, e.subjectId),
            d.tool ? [h("dt", null, "Tool"), h("dd", { class: "mono" }, d.tool)] : null,
            e.security ? [h("dt", null, "Risk"), h("dd", null, `${e.security.riskScore}/100 · session ${e.security.sessionTrust}`)] : null,
            e.security?.capabilities?.length ? [h("dt", null, "Capabilities"), h("dd", null, h("div", { class: "tags" }, e.security.capabilities.map((c) => h("span", { class: "chip outline" }, c))))] : null,
            e.actionMetadata?.humanApproval ? [h("dt", null, "Approved by"), h("dd", null, `${e.actionMetadata.humanApproval.approverId} at ${fullTime(e.actionMetadata.humanApproval.approvedAt)}`)] : null,
            e.model ? [h("dt", null, "Model"), h("dd", null, e.model)] : null,
            e.sources?.length ? [h("dt", null, "Source"), h("dd", null, `${e.sources[0].label} · ${e.sources[0].documentId}`)] : null,
            h("dt", null, "Session"), h("dd", null, h("button", { class: "btn sm ghost", style: "padding:0;height:auto", onclick: () => { closeDetail(); go("activity", { session: e.traceId, q: "", kind: "all" }); render(); } }, e.traceId)),
            h("dt", null, "Tenant"), h("dd", null, `${e.tenantId}${e.systemId ? ` · ${e.systemId}` : ""}`))),

        h("section", null,
          h("h3", { class: "section-label" }, "Evidence"),
          h("dl", { class: "kv" },
            h("dt", null, "Entry hash"), h("dd", null, copyable(e.seal.hash, "entry hash")),
            h("dt", null, "Previous hash"), h("dd", null, copyable(e.seal.prevHash, "previous hash")),
            e.payloadProof?.inputHash ? [h("dt", null, "Input hash"), h("dd", null, copyable(e.payloadProof.inputHash, "input hash"))] : null,
            e.payloadProof?.outputHash ? [h("dt", null, "Output hash"), h("dd", null, copyable(e.payloadProof.outputHash, "output hash"))] : null,
            h("dt", null, "Timestamped"),
            h("dd", null, anchor
              ? h("span", null, h("span", { class: `chip ${anchor.publicTsa ? "ok" : "warn"}`, style: "margin-right:6px" }, h("span", { class: "dot" }), anchor.publicTsa ? "Public TSA" : "Local mock"), `${anchor.receipt.tsaAuthority}, ${fullTime(anchor.receipt.anchoredAt)} (batch #${anchor.receipt.firstSeq}–#${anchor.receipt.lastSeq})`)
              : h("span", { class: "muted" }, "Waiting for the next anchoring run"))),
          h("div", { style: "display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap" },
            h("button", { class: "btn sm", onclick: async () => {
              const ok = (await entryHash(e)) === e.seal.hash;
              verifyOut.textContent = ok ? "✓ Recomputed in your browser: contents match the seal." : "✕ Contents do not match the seal.";
              verifyOut.style.color = ok ? cssVar("--ok") : cssVar("--crit");
            } }, icon("shieldCheck"), "Verify this entry"),
            verifyOut)),

        h("section", null,
          h("button", { class: "btn sm ghost", style: "padding-left:0", onclick: (ev) => { raw.hidden = !raw.hidden; ev.currentTarget.lastChild.textContent = raw.hidden ? "Show raw record" : "Hide raw record"; } }, icon("eye"), h("span", null, "Show raw record")),
          raw)),
      h("div", { class: "drawer-foot" },
        d.agent && e.security && !frozenAgents().has(d.agent) ? h("button", { class: "btn danger", onclick: () => freeze(d.agent) }, icon("snow"), `Freeze ${d.agent}`) : null,
        d.agent && frozenAgents().has(d.agent) ? h("button", { class: "btn", onclick: () => unfreeze(d.agent) }, icon("play"), `Unfreeze ${d.agent}`) : null,
        h("button", { class: "btn", onclick: closeDetail }, "Close")));
    document.body.append(scrim, drawer);
    drawer.querySelector(".icon-btn").focus();
  }

  // ── Approvals ─────────────────────────────────────────────────────────────

  function approvalHistory() {
    const rows = [];
    for (const e of state.chain) {
      if (e.operation !== "approval_requested") continue;
      const tool = e.actionMetadata?.toolName;
      const next = state.chain.find((x) => x.seal.seq > e.seal.seq && x.traceId === e.traceId && x.actionMetadata?.toolName === tool && (x.operation === "tool_call_authorized" || x.operation === "tool_call_blocked"));
      let outcome = "Pending", by = "", level = "warn";
      if (next?.operation === "tool_call_authorized") { outcome = "Approved"; by = next.actionMetadata?.humanApproval?.approverId ?? ""; level = "ok"; }
      if (next?.operation === "tool_call_blocked") {
        const f = next.security?.findings?.find((x) => x.rule === "enforcement.approval_required");
        outcome = /no response/.test(f?.description ?? "") ? "Timed out" : "Denied";
        by = (f?.description ?? "").replace(/^Approval refused by /, "");
        level = "crit";
      }
      rows.push({ e, tool, outcome, by, level, decided: next });
    }
    return rows.reverse();
  }

  function viewApprovals() {
    const pending = [...state.approvals.values()];
    const history = approvalHistory();
    return h("div", null,
      pageHead("Approvals", `Sensitive actions after untrusted input wait here for a named person. No answer within ${state.policy?.approvalTimeoutSec ?? 120}s is a refusal.`,
        [h("label", { class: "muted", style: "display:flex;align-items:center;gap:8px;font-size:12.5px" }, "Deciding as",
          h("input", { class: "input", id: "approver-id", value: state.approver, placeholder: "your.name@company", style: "width:220px",
            onchange: (ev) => rememberApprover(ev.target.value.trim()) }))]),
      h("div", { class: "stack" },
        pending.length ? pending.map((a) => {
          const total = Date.parse(a.expiresAt) - Date.parse(a.requestedAt);
          const left = Math.max(0, Date.parse(a.expiresAt) - Date.now());
          return h("section", { class: "approval", "aria-label": `Approval for ${a.tool}` },
            h("div", { style: "min-width:0" },
              h("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:8px;flex-wrap:wrap" },
                h("span", { class: "chip warn" }, h("span", { class: "dot" }), "Waiting for you"),
                (a.needed ?? 1) > 1 ? h("span", { class: "chip crit" }, `Two people · ${(a.approvedBy || []).length} of ${a.needed} approved${(a.approvedBy || []).length ? ` (${a.approvedBy.join(", ")})` : ""}`) : null,
                h("span", { class: "chip outline" }, `Risk ${a.riskScore}/100`),
                h("span", { class: "muted", style: "font-size:12px" }, `Requested ${ago(a.requestedAt)}`)),
              h("h3", null, `${a.agentId} wants to run `, h("span", { class: "mono" }, a.tool)),
              h("p", { class: "reasons" }, a.reasons.join(" · ")),
              h("pre", { class: "codebox" }, JSON.stringify(a.args, null, 2)),
              h("div", { class: "timer" }, h("i", { style: `width:${(left / total) * 100}%`, dataset: { timer: a.id } }))),
            h("div", { class: "approval-side" },
              h("button", { class: "btn ok", onclick: () => decide(a, true) }, icon("check"), "Approve"),
              h("button", { class: "btn danger", onclick: () => decide(a, false) }, icon("block"), "Deny"),
              h("span", { class: "muted", style: "font-size:12px;text-align:center", dataset: { countdown: a.id } }, countdown(a))));
        }) : h("section", { class: "card" }, empty("check", "Nothing waiting for approval", "When an agent tries something sensitive after reading outside content, it will appear here.")),

        h("section", { class: "card" },
          h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Decision history"), h("span", { class: "card-sub" }, "Sealed with the decider's name")),
          history.length ? h("div", { class: "table-wrap" }, h("table", null,
            h("thead", null, h("tr", null, h("th", null, "Requested"), h("th", null, "Agent"), h("th", null, "Action"), h("th", null, "Outcome"), h("th", null, "By"))),
            h("tbody", null, history.map((r) => h("tr", { onclick: () => openDetail((r.decided ?? r.e).seal.seq) },
              h("td", { class: "num", style: "white-space:nowrap" }, clock(r.e.at)),
              h("td", null, r.e.subjectId),
              h("td", { class: "mono" }, r.tool ?? ""),
              h("td", null, h("span", { class: `chip ${r.level}` }, h("span", { class: "dot" }), r.outcome)),
              h("td", null, r.by || h("span", { class: "muted" }, "—"))))))) : empty("approval", "No decisions yet"))));
  }

  // ── Review & tune ─────────────────────────────────────────────────────────

  const RULE_NAMES = {
    "policy.tool_not_allowed": "Tool outside the agent's list",
    "policy.unknown_agent": "Agent not in the policy",
    "policy.unknown_tool": "Tool not in the policy",
    "policy.secret_access": "Reading secrets",
    "exfiltration.unapproved_destination": "Sending to an unapproved place",
    "exfiltration.secret_in_outbound": "Secret in an outgoing message",
    "taint.sensitive_action_after_injection": "Sensitive action after a trick",
    "taint.sensitive_action_after_untrusted_input": "Sensitive action after outside content",
    "decoy.credential_used": "Trap credential used",
    "enforcement.approval_required": "Needed a person's approval",
    "personal_data.no_purpose": "Personal data without a job for it",
    "personal_data.bulk": "Too much personal data",
    "personal_data.other_person": "Another person's data",
    "personal_data.sent_out": "Personal data sent out",
    "personal_data.copied_out": "Personal data copied elsewhere",
    "personal_data.daily_limit": "Slow personal-data collection",
    "containment.stop_oversight": "Tried to stop Witness",
    "containment.bypass_oversight": "Tried to go around Witness",
    "sequence.collect_then_send": "Collected a lot, then sent out",
    "sequence.workaround_after_refusal": "Another route after a refusal",
    "limits.daily_outbound": "Daily send limit reached",
    "approval.two_person": "Needs two people",
    ...CONTAINMENT,
  };
  function ruleName(rule) { return RULE_NAMES[rule] || rule; }

  async function loadReview() {
    state.review = { loading: true };
    try { state.review = await api("/api/watch/review"); } catch (err) { state.review = { error: err.message }; }
    const ids = new Set((state.review.suggestions || []).map((s) => s.id));
    for (const id of [...state.reviewPicked]) if (!ids.has(id)) state.reviewPicked.delete(id);
    render();
  }

  async function markItem(item, label) {
    if (!requireLive() || !allowed("approver", "review flagged actions")) return;
    let who = keyName() || state.approver;
    if (!who) {
      who = await modal({ title: "Who is reviewing?", text: "Every review is sealed with the name of the person who made it.", fieldLabel: "Your ID or email", fieldRequired: true, confirmLabel: "Continue" });
      if (!who) return;
      rememberApprover(who);
    }
    const note = await modal({
      title: label === "real" ? "Mark as a real problem?" : "Mark as a false alarm?",
      text: label === "real"
        ? `${item.agentId} → ${item.tool} should be stopped. Witness will never suggest allowing it.`
        : `${item.agentId} → ${item.tool} was normal work. Witness may suggest a rule change so it is not flagged again.`,
      fieldLabel: "Note (optional)", confirmLabel: label === "real" ? "Real problem" : "False alarm", danger: label === "real",
    });
    if (note === null) return;
    try {
      await post("/api/watch/feedback", { seq: item.seq, label, by: who, note: String(note).trim() });
      toast(label === "real" ? "Marked as a real problem" : "Marked as a false alarm", `Sealed as ${who}.`, "ok");
      await loadReview();
    } catch (err) { toast("Could not record the review", err.message, "crit"); }
  }

  async function applyPicked() {
    if (!requireLive() || !allowed("operator", "change the policy")) return;
    const ids = [...state.reviewPicked];
    if (!ids.length) { toast("Pick at least one change", "Tick the suggestions you want to apply.", "warn"); return; }
    const named = keyName();
    const actor = named || await modal({ title: "Who is making the change?", text: "Policy changes are sealed with a name.", fieldLabel: "Your name or email", fieldValue: state.approver, fieldRequired: true, confirmLabel: "Continue" });
    if (!actor) return;
    if (!named) rememberApprover(actor);
    const reason = await modal({
      title: `Apply ${ids.length} change${ids.length === 1 ? "" : "s"}?`,
      text: "They become a new policy version straight away. The old version is kept and can be restored from Policy & integrations.",
      fieldLabel: "Reason", fieldValue: "Tuned from watch-only review", fieldRequired: true, confirmLabel: "Apply as new version",
    });
    if (!reason) return;
    try {
      const r = await post("/api/watch/apply", { ids, actor, reason });
      state.policy = r.policy;
      state.policyHistory = null;
      state.reviewPicked.clear();
      toast(`Policy version ${r.policy.version} is live`, "The change is sealed in the evidence.", "ok");
      await loadReview();
    } catch (err) { toast("Could not apply the changes", err.message, "crit"); }
  }

  function describeChange(s) {
    const list = Array.isArray(s.value) ? s.value.join(", ") : s.value;
    if (s.kind === "add_tool") return h("span", null, "Let ", h("b", null, s.agentId), " use ", h("span", { class: "mono" }, list));
    if (s.kind === "add_destination") return h("span", null, "Let ", h("b", null, s.agentId), " send to ", h("span", { class: "mono" }, list));
    if (s.kind === "new_agent") return h("span", null, "Add ", h("b", null, s.agentId), " with only ", h("span", { class: "mono" }, list));
    return h("span", null, "Limit ", h("b", null, s.agentId), " to ", h("span", { class: "mono" }, list), " instead of every tool");
  }

  function viewReview() {
    if (state.sample) {
      return h("div", null, pageHead("Review & tune", "Mark what the guard flagged as a real problem or a false alarm, and let Witness suggest better rules."),
        h("section", { class: "card" }, empty("eye", "Not available on sample evidence", "Connect to a Witness server to review flagged actions.")));
    }
    if (state.review === null) loadReview();
    const r = state.review || { loading: true };
    const head = pageHead("Review & tune", "Mark each flagged action as a real problem or a false alarm. Your answers are sealed, and Witness suggests rule changes from them. Nothing changes until you apply it.",
      [h("button", { class: "btn sm ghost", onclick: loadReview }, "Refresh")]);
    if (r.loading) return h("div", null, head, h("section", { class: "card" }, empty("eye", "Loading…")));
    if (r.error) return h("div", null, head, h("section", { class: "card" }, empty("alert", "Could not load the review", r.error)));

    const t = r.totals;
    const reviewedCount = t.real + t.falseAlarm;
    const items = r.items.slice().sort((a, b) => (a.feedback ? 1 : 0) - (b.feedback ? 1 : 0) || b.seq - a.seq);
    return h("div", null, head,
      h("div", { class: "grid kpis", style: "margin-bottom:16px" },
        kpi("Flagged or blocked", nf.format(t.flagged), "eye", "", "Actions the guard stopped, or would have"),
        kpi("Waiting for review", nf.format(t.unreviewed), "hand", t.unreviewed ? "warn" : "", "Mark each one below"),
        kpi("Real problems", nf.format(t.real), "shield", t.real ? "crit" : "", "Rightly flagged"),
        kpi("False alarms", reviewedCount ? `${Math.round((t.falseAlarm / reviewedCount) * 100)}%` : "—", "check", "", `${t.falseAlarm} of ${reviewedCount} reviewed`)),
      h("div", { class: "stack" },
        h("section", { class: "card" },
          h("div", { class: "card-head" },
            h("div", null, h("h2", { class: "card-title" }, "Suggested rule changes"), h("div", { class: "card-sub" }, "From your reviews and from what agents actually did"))),
          h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:10px" },
            r.suggestions.length ? [
              ...r.suggestions.map((s) => h("label", { class: "finding", style: "display:flex;gap:10px;align-items:flex-start;cursor:pointer" },
                h("input", { type: "checkbox", checked: state.reviewPicked.has(s.id) ? "checked" : null, style: "margin-top:3px",
                  onchange: (ev) => { if (ev.target.checked) state.reviewPicked.add(s.id); else state.reviewPicked.delete(s.id); } }),
                h("span", { style: "min-width:0" }, h("div", null, describeChange(s)), h("div", { class: "muted", style: "font-size:12.5px" }, `${s.why}. Based on entries ${s.evidence.slice(0, 6).join(", ")}${s.evidence.length > 6 ? "…" : ""}.`)))),
              h("div", null, h("button", { class: "btn primary", onclick: applyPicked }, icon("policy"), "Apply ticked changes")),
            ] : empty("check", "No suggestions yet", t.unreviewed ? "Mark flagged actions below. False alarms turn into suggested rule changes." : "The rules match what your agents do."))),

        h("section", { class: "card" },
          h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Flagged actions"), h("span", { class: "card-sub" }, "Waiting for review first")),
          items.length ? h("div", { class: "table-wrap" }, h("table", null,
            h("thead", null, h("tr", null, h("th", null, "When"), h("th", null, "Agent → tool"), h("th", null, "Why it was flagged"), h("th", null, "Status"), h("th", null, "Your verdict"))),
            h("tbody", null, items.map((i) => h("tr", null,
              h("td", { class: "num", style: "white-space:nowrap", onclick: () => openDetail(i.seq) }, clock(i.at)),
              h("td", { onclick: () => openDetail(i.seq) }, i.agentId, " → ", h("span", { class: "mono" }, i.tool)),
              h("td", { onclick: () => openDetail(i.seq) }, [...new Set(i.findings.map((f) => ruleName(f.rule)))].join(" · ")),
              h("td", null, h("span", { class: `chip ${i.mode === "watch" ? "warn" : "crit"}` }, h("span", { class: "dot" }),
                i.mode === "watch" ? `Would have ${i.decision === "block" ? "blocked" : "held"}` : "Blocked")),
              h("td", { style: "white-space:nowrap" },
                i.feedback ? h("span", { style: "display:flex;gap:8px;align-items:center" },
                  h("span", { class: `chip ${i.feedback.label === "real" ? "crit" : "ok"}` }, h("span", { class: "dot" }), i.feedback.label === "real" ? "Real problem" : "False alarm"),
                  h("span", { class: "muted", style: "font-size:12px" }, i.feedback.by),
                  h("button", { class: "btn sm ghost", onclick: () => markItem(i, i.feedback.label === "real" ? "false_alarm" : "real") }, "Change"))
                  : h("span", { style: "display:flex;gap:6px" },
                    h("button", { class: "btn sm danger", onclick: () => markItem(i, "real") }, "Real problem"),
                    h("button", { class: "btn sm ok", onclick: () => markItem(i, "false_alarm") }, "False alarm"))))))))
            : empty("shieldCheck", "Nothing flagged", "When the guard stops an action, or would have in watch-only mode, it appears here.")),

        h("div", { class: "grid halves" },
          h("section", { class: "card" },
            h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Which rules are noisy"), h("span", { class: "card-sub" }, "Most false alarms first")),
            r.rules.length ? h("div", { class: "table-wrap" }, h("table", null,
              h("thead", null, h("tr", null, h("th", null, "Rule"), h("th", null, "Flagged"), h("th", null, "Real"), h("th", null, "False alarm"), h("th", null, "Not reviewed"))),
              h("tbody", null, r.rules.map((x) => h("tr", null,
                h("td", null, ruleName(x.rule)), h("td", { class: "num" }, x.flagged), h("td", { class: "num" }, x.real), h("td", { class: "num" }, x.falseAlarm), h("td", { class: "num" }, x.unreviewed))))))
              : empty("check", "No rules have fired yet")),
          h("section", { class: "card" },
            h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Allowed but never used"), h("span", { class: "card-sub" }, "Worth removing by hand")),
            h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:8px" },
              r.unused.length ? r.unused.map((u) => h("div", null, h("b", null, u.agentId), ": ", h("span", { class: "mono" }, u.tools.join(", "))))
                : empty("check", "Every allowed tool was used"))))));
  }

  // ── Personal data ─────────────────────────────────────────────────────────

  const KIND_NAMES = { email: "Email", phone: "Phone", card: "Card number", national_id: "National ID", bank_account: "Bank account", person: "Named person", recipient: "Message to them" };

  async function lookupPerson(value) {
    if (!requireLive()) return;
    if (!value) { toast("Enter an email, phone number or ID", "", "warn"); return; }
    let who = keyName() || state.approver;
    if (!who) {
      who = await modal({ title: "Who is searching?", text: "Every lookup is sealed with the name of the person who made it. The value you search for is not stored.", fieldLabel: "Your ID or email", fieldRequired: true, confirmLabel: "Continue" });
      if (!who) return;
      rememberApprover(who);
    }
    try {
      const r = await post("/api/personal-data/lookup", { value, by: who });
      state.lookup = { matches: r.matches, at: new Date().toISOString() };
      render();
    } catch (err) { toast("Lookup failed", err.message, "crit"); }
  }

  function personalEvents() {
    return state.chain.filter((e) => e.security?.personalData).slice(-200).reverse();
  }

  function viewPrivacy() {
    const jobs = Object.entries(state.policy?.agents ?? {}).map(([name, a]) => ({ name, job: a.personalData }));
    const places = state.policy?.personalDataLocations ?? [];
    const stores = Object.entries(state.policy?.tools ?? {}).filter(([, t]) => t.personalData).map(([n]) => n);
    const recent = personalEvents();
    const input = h("input", { class: "input", id: "lookup-value", type: "search", autocomplete: "off", placeholder: "e.g. jane@example.com or +44 20 7946 0958", style: "flex:1;min-width:220px" });
    const search = () => lookupPerson(input.value.trim());
    input.addEventListener("keydown", (ev) => { if (ev.key === "Enter") search(); });
    const L = state.lookup;
    return h("div", null,
      pageHead("Personal data", "Which agents may use personal data and for what, where it lives, and every AI action that touched it. Witness keeps fingerprints, never the data itself."),
      h("div", { class: "stack" },
        h("section", { class: "card" },
          h("div", { class: "card-head" }, h("div", null, h("h2", { class: "card-title" }, "Who touched my data?"), h("div", { class: "card-sub" }, "Find every AI action involving one person. Your search is sealed; the value is not stored."))),
          h("div", { class: "card-body" },
            state.sample ? empty("lock", "Not available on sample evidence") : h("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, input, h("button", { class: "btn primary", onclick: search }, icon("search"), "Search")),
            L ? (L.matches.length ? h("div", { class: "table-wrap", style: "margin-top:14px" }, h("table", null,
              h("thead", null, h("tr", null, h("th", null, "When"), h("th", null, "Agent"), h("th", null, "Action"), h("th", null, "Data"), h("th", null, "Outcome"))),
              h("tbody", null, L.matches.slice().reverse().map((m) => h("tr", { onclick: () => openDetail(m.seq) },
                h("td", { class: "num", style: "white-space:nowrap" }, fullTime(m.at)),
                h("td", null, m.agentId),
                h("td", { class: "mono" }, m.tool ?? m.operation),
                h("td", null, m.kinds.map((k) => KIND_NAMES[k] ?? k).join(", ")),
                h("td", null, h("span", { class: `chip ${m.decision === "blocked" ? "crit" : m.watchOnly ? "warn" : "ok"}` }, h("span", { class: "dot" }),
                  m.decision === "blocked" ? "Blocked" : m.watchOnly ? "Flagged (watch-only)" : "Allowed")))))))
              : h("p", { class: "muted", style: "margin-top:14px" }, "No AI action in this workspace's evidence touched that value.")) : null)),

        h("div", { class: "grid halves" },
          h("section", { class: "card" },
            h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Each agent's job with personal data"), h("span", { class: "card-sub" }, "No job means no personal data")),
            h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:10px" },
              jobs.length ? jobs.map((j) => h("div", { class: "finding" },
                h("div", { style: "display:flex;justify-content:space-between;gap:8px" }, h("b", null, j.name),
                  j.job ? h("span", { class: "chip ok" }, h("span", { class: "dot" }), "Has a job") : h("span", { class: "chip outline" }, "Not allowed")),
                j.job ? h("span", { class: "muted", style: "font-size:12.5px" },
                  `${j.job.purpose} · up to ${j.job.maxRecordsPerSession ?? 20} per session · ${j.job.multiplePeople ? "many people per session" : "one person per session"} · ${j.job.mayShare ? "may share" : "replies to that person only"}`) : null))
                : empty("agents", "No agents in the policy"))),
          h("section", { class: "card" },
            h("div", { class: "card-head", style: "padding-bottom:12px" }, h("h2", { class: "card-title" }, "Where personal data lives"), h("span", { class: "card-sub" }, "Always checked, whatever the content")),
            h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:8px" },
              stores.length || places.length ? [
                ...stores.map((s) => h("div", null, h("span", { class: "chip outline" }, "Tool"), " ", h("span", { class: "mono" }, s))),
                ...places.map((s) => h("div", null, h("span", { class: "chip outline" }, "Place"), " ", h("span", { class: "mono" }, s))),
              ] : empty("lock", "None marked yet", "Mark tools and folders that hold personal data in the policy.")))),

        h("section", { class: "card" },
          h("div", { class: "card-head" }, h("div", null, h("h2", { class: "card-title" }, "Recent actions involving personal data"), h("div", { class: "card-sub" }, "Newest first"))),
          h("div", { class: "card-body", style: "padding:8px 0 4px" },
            recent.length ? h("div", { class: "feed" }, recent.slice(0, 25).map(eventRow)) : empty("lock", "No personal data handled yet")))));
  }

  // ── Agents ────────────────────────────────────────────────────────────────

  function viewAgents() {
    const list = agentList();
    return h("div", null,
      pageHead("Agents", "Each agent acts only within its policy. Freezing an agent blocks its next tool call everywhere, instantly."),
      list.length ? h("div", { class: "grid agents" }, list.map((a) =>
        h("section", { class: `card agent ${a.frozen ? "frozen" : ""}` },
          h("div", { class: "agent-head" },
            h("div", { class: "avatar" }, initials(a.name)),
            h("div", { style: "min-width:0;flex:1" },
              h("div", { class: "agent-name" }, a.name),
              h("div", { class: "muted", style: "font-size:12px" }, a.lastSeen ? `Last active ${ago(a.lastSeen)}` : "No activity yet")),
            a.frozen ? h("span", { class: "chip crit" }, h("span", { class: "dot" }), "Frozen") : h("span", { class: "chip ok" }, h("span", { class: "dot" }), "Active")),
          a.frozen ? h("div", { class: "quote", style: "font-family:var(--font)" }, a.frozenReason) : null,
          h("div", { class: "stats" },
            h("div", { class: "stat" }, h("b", null, a.actions), h("span", null, "Allowed actions")),
            h("div", { class: "stat" }, h("b", { style: a.blocked ? `color:${cssVar("--crit")}` : null }, a.blocked), h("span", null, "Blocked")),
            h("div", { class: "stat" }, h("b", { style: a.injections ? `color:${cssVar("--crit")}` : null }, a.injections), h("span", null, "Injections seen"))),
          a.policy ? h("div", { style: "display:flex;flex-direction:column;gap:8px" },
            h("div", { class: "section-label", style: "margin:0" }, "Allowed tools"),
            h("div", { class: "tags" }, a.policy.allowedTools.map((t) => h("span", { class: "chip outline mono" }, t))),
            h("div", { class: "muted", style: "font-size:12.5px" },
              `Can send to: ${a.policy.allowedDestinations?.length ? a.policy.allowedDestinations.join(", ") : "nowhere outside"} · Credential stores: ${a.policy.mayReadSecrets ? "allowed" : "never"}`),
            h("div", { class: "section-label", style: "margin:4px 0 0" }, "Containment"),
            h("div", { class: "tags" },
              h("span", { class: `chip ${a.policy.mayModifyConfig ? "warn" : "ok"}` }, a.policy.mayModifyConfig ? "Can edit its config" : "Can't edit its own rules"),
              h("span", { class: `chip ${a.policy.maySpawn ? "warn" : "ok"}` }, a.policy.maySpawn ? "Can start background jobs" : "Background jobs need approval"),
              a.policy.maxActionsPerMinute ? h("span", { class: "chip outline" }, `${a.policy.maxActionsPerMinute} actions/min`) : null,
              a.policy.maxActionsPerSession ? h("span", { class: "chip outline" }, `${a.policy.maxActionsPerSession} per session`) : null,
              a.policy.validUntil ? h("span", { class: `chip ${Date.parse(a.policy.validUntil) < Date.now() ? "crit" : "outline"}` }, `Valid until ${new Date(a.policy.validUntil).toLocaleDateString()}`) : null))
            : h("div", { class: "muted", style: "font-size:12.5px" }, "No policy registered: every tool call by this agent is refused."),
          h("div", { style: "display:flex;gap:8px;margin-top:auto" },
            a.frozen ? h("button", { class: "btn", onclick: () => unfreeze(a.name) }, icon("play"), "Unfreeze") : h("button", { class: "btn danger", onclick: () => freeze(a.name) }, icon("snow"), "Freeze"),
            h("button", { class: "btn ghost", onclick: () => go("activity", { agent: a.name, kind: "all", q: "", session: "" }) }, "View activity")))))
        : h("section", { class: "card" }, empty("agents", "No agents yet", "Agents appear when they are added to the policy or first act through Witness.")));
  }

  // ── Integrity ─────────────────────────────────────────────────────────────

  function receiptCopiesText() {
    const copies = state.verify?.receiptCopies ?? state.status?.receiptCopies;
    if (state.sample) return "Not available for samples";
    if (!copies) return "—";
    if (!copies.length) return "Not set up: receipts are on this server only";
    return copies.map((c) => `${c.target}: ${c.lastError ? `failing (${c.lastError})` : c.behind ? `${c.behind} waiting` : "up to date"}`).join(" · ");
  }

  function viewIntegrity() {
    const v = state.clientVerify;
    const sv = state.verify;
    const total = state.chain.length;
    const anchored = anchoredCount();
    const ok = v ? v.ok && (!sv || sv.ok) : null;

    return h("div", null,
      pageHead("Evidence & integrity", "Proof that the record has not been edited, removed or rebuilt, checkable by anyone, offline.",
        [h("button", { class: "btn", onclick: serverVerify }, icon("shieldCheck"), "Verify now"),
         h("button", { class: "btn", onclick: anchorNow, disabled: state.sample }, icon("anchor"), "Timestamp now"),
         h("button", { class: "btn", onclick: downloadReport, disabled: state.sample }, icon("file"), "Auditor report (PDF)"),
         h("button", { class: "btn primary", onclick: exportEvidence, disabled: !total }, icon("download"), "Export evidence")]),
      olderNote(),
      h("div", { class: "stack" },
        h("section", { class: "card" },
          h("div", { class: "verify-hero" },
            h("div", { class: `seal-badge ${ok === null ? "pending" : ok ? "" : "crit"}` }, icon(ok === false ? "shieldX" : "shieldCheck")),
            h("div", { style: "flex:1 1 280px;min-width:0" },
              h("div", { class: "verify-title" }, ok === null ? "Verifying…" : ok ? "Evidence intact" : "Evidence has been altered"),
              h("div", { class: "muted" }, ok === false ? (v && !v.ok ? v.reason : sv?.chain?.failureReason ?? sv?.anchors?.find((a) => !a.ok)?.reason) :
                `${nf.format(total)} sealed entries, every link and hash recomputed in your browser${v ? ` in ${v.ms} ms` : ""}.`)),
            h("dl", { class: "kv", style: "flex:1 1 260px;grid-template-columns:150px 1fr" },
              h("dt", null, "Browser check"), h("dd", null, v ? (v.ok ? "Passed" : "Failed") : "Running"),
              h("dt", null, "Server check"), h("dd", null, sv ? (sv.ok ? `Passed · ${fullTime(sv.chain.verifiedAt)}` : "Failed") : state.sample ? "Not available for samples" : "Not run yet"),
              h("dt", null, "Timestamped"), h("dd", null, `${nf.format(anchored)} of ${nf.format(total)} entries`),
              h("dt", null, "Copies off server"), h("dd", null, receiptCopiesText())))),

        h("div", { class: "grid halves" },
          h("section", { class: "card" },
            h("div", { class: "card-head" }, h("div", null, h("h2", { class: "card-title" }, "Public timestamp anchors"), h("div", { class: "card-sub" }, "Batches of entries timestamped by an independent RFC 3161 authority"))),
            h("div", { class: "card-body", style: "padding:10px 0 4px" },
              state.anchors.length ? [...state.anchors].reverse().map((a) => {
                const r = a.receipt;
                const left = total ? (r.firstSeq / total) * 100 : 0;
                const width = total ? ((r.lastSeq - r.firstSeq + 1) / total) * 100 : 0;
                const check = sv?.anchors?.find((x) => x.batchId === r.batchId);
                return h("div", { class: "anchor-row" },
                  h("div", { class: "ev-icon", style: a.publicTsa ? `background:${cssVar("--ok-soft")};color:${cssVar("--ok")}` : `background:${cssVar("--warn-soft")};color:${cssVar("--warn")}` }, icon("anchor")),
                  h("div", { style: "min-width:0" },
                    h("div", { style: "font-weight:550" }, `Entries #${r.firstSeq}–#${r.lastSeq}`),
                    h("div", { class: "muted", style: "font-size:12px" }, `${r.tsaAuthority} · ${fullTime(r.anchoredAt)}`),
                    check?.timestamp?.trusted ? h("div", { class: "muted", style: "font-size:12px" }, `Signature checked: ${check.timestamp.authority}, chains to ${check.timestamp.root}`) : null,
                    h("div", { class: "coverage", title: "Share of the record covered by this anchor" }, h("i", { class: a.publicTsa ? "" : "mock", style: `left:${left}%;width:${Math.max(width, 1.5)}%` }))),
                  check ? h("span", { class: `chip ${check.ok ? "ok" : "crit"}` }, h("span", { class: "dot" }), check.ok ? "Verified" : "Mismatch")
                    : h("span", { class: `chip ${a.publicTsa ? "ok" : "warn"}` }, a.publicTsa ? "Public" : "Mock"));
              }) : empty("anchor", "No anchors yet", `The first batch is timestamped within ${state.policy?.anchorIntervalSec ?? 60} seconds of activity.`))),

          h("section", { class: "card" },
            h("div", { class: "card-head" }, h("h2", { class: "card-title" }, "How this proof works")),
            h("div", { class: "card-body" },
              h("ol", { style: "margin:0;padding-left:18px;display:flex;flex-direction:column;gap:10px;color:var(--text-2);font-size:13.5px" },
                h("li", null, h("b", { style: "color:var(--text)" }, "Every entry is sealed. "), "Its hash covers its contents and the previous entry's hash, so editing, removing or reordering anything breaks the chain at that point."),
                h("li", null, h("b", { style: "color:var(--text)" }, "Batches are timestamped publicly. "), "A Merkle root of each batch is signed by an independent timestamp authority. Witness checks that signature and its certificate chain, so a stamp cannot be faked, and rebuilding the chain no longer matches."),
                h("li", null, h("b", { style: "color:var(--text)" }, "Receipts are copied off the server. "), "Each receipt is written at once to locked storage the server's own administrators cannot change, so even they cannot remove the latest proof."),
                h("li", null, h("b", { style: "color:var(--text)" }, "Anyone can check it. "), "Export the evidence and open it in the offline verifier: no Witness server, account or internet needed.")),
              h("div", { style: "display:flex;gap:8px;margin-top:16px;flex-wrap:wrap" },
                h("a", { class: "btn", href: "../verifier", target: "_blank", rel: "noopener" }, icon("external"), "Open offline verifier")))))));
  }

  // ── Settings ──────────────────────────────────────────────────────────────

  function viewSettings() {
    const p = state.policy;
    const s = state.status;
    const destinations = s?.alertDestinations ?? [];
    const results = state.alertTest?.results ?? [];
    return h("div", null,
      pageHead("Policy & integrations", "How Witness decides, where alerts go, and how this deployment is configured.",
        [h("button", { class: "btn primary", onclick: editPolicy, disabled: state.sample || !p || !can("operator"), title: can("operator") ? "" : "Needs an operator key" }, icon("policy"), "Edit policy")]),
      h("div", { class: "grid halves" },
        h("section", { class: "card" },
          h("div", { class: "card-head" }, h("div", null, h("h2", { class: "card-title" }, "Alert destinations"), h("div", { class: "card-sub" }, "Blocks, injections, freezes and approval requests are sent here"))),
          h("div", { class: "card-body", style: "display:flex;flex-direction:column;gap:10px" },
            destinations.length ? destinations.map((d) => {
              const r = results.find((x) => x.destination === d);
              return h("div", { style: "display:flex;align-items:center;gap:10px;padding:10px;border:1px solid var(--border);border-radius:var(--r)" },
                h("span", { class: "kpi-icon" }, icon("bell")),
                h("div", { style: "flex:1;min-width:0" }, h("div", { style: "font-weight:550" }, destName(d)), h("div", { class: "muted", style: "font-size:12px" }, destHint(d))),
                r ? h("span", { class: `chip ${r.ok ? "ok" : "crit"}`, title: r.error || "" }, h("span", { class: "dot" }), r.ok ? "Delivered" : "Failed") : null);
            }) : empty("bell", "No alert destinations", "Set WITNESS_SLACK_WEBHOOK, WITNESS_TEAMS_WEBHOOK, WITNESS_SPLUNK_HEC_URL or WITNESS_SYSLOG on the server."),
            h("div", null, h("button", { class: "btn", onclick: testAlerts, disabled: state.sample || !destinations.length }, icon("bell"), "Send test alert")))),

        h("section", { class: "card" },
          h("div", { class: "card-head" }, h("h2", { class: "card-title" }, "Deployment")),
          h("div", { class: "card-body" },
            h("dl", { class: "kv" },
              h("dt", null, "Mode"), h("dd", null, p ? (p.mode === "watch" ? "Watch-only: records what would be stopped, stops nothing except manual freezes" : "Enforce: blocks and holds actions") : "—"),
              h("dt", null, "Model gateway"), h("dd", null, s?.proxy ? `Port ${s.proxy.port} → ${s.proxy.upstream}` : "Not running (SDK mode)"),
              h("dt", null, "Failure mode"), h("dd", null, s?.proxy?.failMode === "closed" ? "Fail-closed: nothing reaches the model unrecorded" : "—"),
              h("dt", null, "Untrusted input"), h("dd", null, p ? (p.untrustedSensitiveAction === "block" ? "Sensitive actions are blocked" : "Sensitive actions need a person's approval") : "—"),
              h("dt", null, "Approval timeout"), h("dd", null, p ? `${p.approvalTimeoutSec}s, then refused` : "—"),
              h("dt", null, "Timestamping"), h("dd", null, p ? `Every ${p.anchorIntervalSec}s to a public RFC 3161 authority` : "—"),
              h("dt", null, "Decoy credentials"), h("dd", null, p ? `${p.decoyCount} planted (values never shown)` : "—"),
              h("dt", null, "Auto-freeze"), h("dd", null, p?.escalation ? `After ${p.escalation.maxViolations} serious refusals within ${Math.round(p.escalation.windowSec / 60)} minutes` : "—"),
              h("dt", null, "Behaviour baseline"), h("dd", null, p?.baseline ? `After ${p.baseline.warmup} actions, a never-used tool ${p.baseline.action === "review" ? "needs approval" : "is flagged"}` : "—"),
              h("dt", null, "Sign-in"), h("dd", null, state.authRequired ? "Access key required" : "Open (set WITNESS_API_KEY in production)")))),

        p?.protectedResources ? h("section", { class: "card", style: "grid-column:1/-1" },
          h("div", { class: "card-head" }, h("div", null, h("h2", { class: "card-title" }, "Protected from every agent"), h("div", { class: "card-sub" }, "No agent may change these, whatever it decides or is told. Changing them is blocked; touching Witness's own records also freezes the agent."))),
          h("div", { class: "card-body grid halves", style: "grid-template-columns:repeat(auto-fit,minmax(240px,1fr))" },
            [["witness", "Witness records & controls", "crit"], ["agent_config", "Agent instructions & configuration", "warn"], ["system", "Persistence & system locations", "warn"]].map(([kind, label, level]) =>
              h("div", { style: "display:flex;flex-direction:column;gap:8px" },
                h("div", { style: "font-weight:550" }, label),
                h("div", { class: "tags" }, p.protectedResources.filter((r) => r.kind === kind).map((r) => h("span", { class: `chip ${level} mono` }, r.pattern))))))) : null,

        h("section", { class: "card", style: "grid-column:1/-1" },
          h("div", { class: "card-head", style: "padding-bottom:12px" }, h("div", null, h("h2", { class: "card-title" }, "Tool policy"), h("div", { class: "card-sub" }, "What each tool can do. Sensitive capabilities need a trusted session."))),
          p?.tools ? h("div", { class: "table-wrap" }, h("table", null,
            h("thead", null, h("tr", null, h("th", null, "Tool"), h("th", null, "Capabilities"), h("th", null, "Output"), h("th", null, "Agents allowed"))),
            h("tbody", null, Object.entries(p.tools).map(([name, t]) => h("tr", { style: "cursor:default" },
              h("td", { class: "mono" }, name),
              h("td", null, h("div", { class: "tags" }, t.capabilities.map((c) => h("span", { class: `chip ${["read_secrets", "external_send", "execute", "permission_change", "payment", "delete"].includes(c) ? "warn" : "outline"}` }, c)))),
              h("td", null, t.outputTrusted ? h("span", { class: "chip ok" }, "Trusted") : h("span", { class: "chip outline" }, "Untrusted")),
              h("td", null, Object.entries(p.agents).filter(([, a]) => a.allowedTools.includes(name)).map(([n]) => n).join(", ") || h("span", { class: "muted" }, "None")))))))
            : empty("policy", "Policy not available")),
        state.sample ? null : policyHistoryCard()));
  }

  function policyHistoryCard() {
    if (state.policyHistory === null) loadPolicyHistory();
    const versions = (state.policyHistory || []).slice().reverse();
    return h("section", { class: "card", style: "grid-column:1/-1" },
      h("div", { class: "card-head", style: "padding-bottom:12px" }, h("div", null,
        h("h2", { class: "card-title" }, "Policy versions"),
        h("div", { class: "card-sub" }, "Every change, who made it and why. The history is hash-chained and each change is also sealed in the evidence."))),
      versions.length ? h("div", { class: "table-wrap" }, h("table", null,
        h("thead", null, h("tr", null, h("th", null, "Version"), h("th", null, "When"), h("th", null, "By"), h("th", null, "Reason"), h("th", null, "Policy hash"))),
        h("tbody", null, versions.map((v) => h("tr", { style: "cursor:default" },
          h("td", null, h("span", { class: `chip ${v.version === state.policy?.version ? "ok" : "outline"}` }, `v${v.version}${v.version === state.policy?.version ? " · live" : ""}`)),
          h("td", { title: fullTime(v.at) }, ago(v.at)),
          h("td", null, v.actor),
          h("td", null, v.reason),
          h("td", { class: "mono" }, short(v.policyHash)))))))
        : h("div", { class: "card-body muted" }, "No versions recorded yet."));
  }
  function destName(d) { return { slack: "Slack", teams: "Microsoft Teams", splunk: "Splunk (HEC)", "syslog-cef": "SIEM via syslog (CEF)", webhook: "Webhook", file: "Alert log file" }[d] ?? d; }
  function destHint(d) { return { slack: "Incoming webhook", teams: "Workflows webhook", splunk: "HTTP Event Collector", "syslog-cef": "Microsoft Sentinel, QRadar, ArcSight", webhook: "JSON POST", file: "JSON lines for a log forwarder" }[d] ?? ""; }

  // ── Sign-in ───────────────────────────────────────────────────────────────

  async function renderSignIn(session) {
    shellBuilt = false;
    closeDetail();
    const s = session ?? await fetch(`${API}/api/session`, { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({}));
    const methods = s.methods ?? { key: true, password: false, sso: null };
    const app = document.getElementById("app");
    const err = h("div", { class: "error-text", role: "alert" });
    // A failed company login comes back as ?signin_error=…; show it once, then tidy the address.
    const back = new URLSearchParams(location.search).get("signin_error");
    if (back) { err.textContent = back; history.replaceState(null, "", location.pathname + location.hash); }

    const finish = async () => {
      state.authRequired = true;
      await loadWorkspaces();
      await Promise.all([refreshStatus(), refreshPolicy()]);
      connectStream();
    };
    const send = async (body) => {
      const res = await fetch(`${API}/api/session`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
      if (!res) return { error: "Cannot reach the Witness server." };
      const data = await res.json().catch(() => ({}));
      return res.ok ? data : { error: data.error || "Sign-in failed." };
    };
    const brand = (sub) => h("div", { class: "brand", style: "padding:0" }, h("div", { class: "brand-mark" }, icon("lock")),
      h("div", null, h("div", { class: "brand-name" }, "PegBit Witness"), h("div", { class: "brand-sub" }, sub)));
    const card = (...children) => { clear(app); app.append(h("div", { class: "signin" }, h("form", { class: "card signin-card" }, ...children))); return app.querySelector("form"); };

    // Step 2: the six-digit code, or setting up the authenticator app first.
    const codeStep = (step) => {
      const code = h("input", { class: "input", id: "mfa-code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7", placeholder: "123 456", style: "width:100%;font-size:20px;letter-spacing:4px;text-align:center" });
      const setup = step.mfa === "setup";
      const form = card(
        brand(setup ? "Set up your authenticator app" : "Enter your code"),
        setup ? h("div", null,
          h("p", null, "Open Google Authenticator or Microsoft Authenticator on your phone, choose ", h("b", null, "Add account → Enter a setup key"), ", and type this key:"),
          h("div", { class: "codebox mono", style: "font-size:15px;letter-spacing:2px;text-align:center;user-select:all;word-break:break-all" }, step.secret.replace(/(.{4})/g, "$1 ").trim()),
          h("p", { class: "muted", style: "font-size:12.5px" }, "Account name: your email. Type: time-based. Then enter the six-digit code it shows."))
          : h("p", null, "Open your authenticator app and enter the six-digit code for PegBit Witness."),
        h("label", { for: "mfa-code", class: "sr-only" }, "Six-digit code"),
        code, err,
        h("button", { class: "btn primary", type: "submit" }, setup ? "Finish setting up" : "Sign in"),
        h("button", { class: "btn ghost", type: "button", onclick: () => renderSignIn(s) }, "Start again"));
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        err.textContent = "";
        const r = await send({ pending: step.pending, code: code.value.replace(/\s/g, "") });
        if (r.error) { err.textContent = r.error; code.select(); return; }
        await finish();
      });
      code.focus();
    };

    const keyForm = () => {
      const input = h("input", { class: "input", type: "password", id: "access-key", autocomplete: "current-password", placeholder: methods.keyEmergencyOnly ? "Emergency admin key" : "Access key", style: "width:100%" });
      const form = card(
        brand(methods.keyEmergencyOnly ? "Emergency access" : "Sign in to the console"),
        h("p", null, methods.keyEmergencyOnly
          ? "Only for when the normal sign-in is unavailable. Every use of the emergency key is sealed in the evidence."
          : "Enter this deployment's access key. Your session lasts 12 hours and is kept in a secure cookie."),
        h("label", { for: "access-key", class: "sr-only" }, "Access key"),
        input, err,
        h("button", { class: "btn primary", type: "submit" }, "Sign in"),
        methods.password || methods.sso ? h("button", { class: "btn ghost", type: "button", onclick: () => renderSignIn(s) }, "Back") : null);
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        err.textContent = "";
        const r = await send({ apiKey: input.value });
        if (r.error) { err.textContent = r.error; input.select(); return; }
        await finish();
      });
      input.focus();
    };

    if (!methods.password && !methods.sso) { keyForm(); return; }

    const email = h("input", { class: "input", type: "email", id: "signin-email", autocomplete: "username", placeholder: "you@organisation.org", style: "width:100%" });
    const password = h("input", { class: "input", type: "password", id: "signin-password", autocomplete: "current-password", placeholder: "Password", style: "width:100%" });
    const form = card(
      brand("Sign in as yourself"),
      methods.sso ? h("a", { class: "btn primary", href: `${API}/api/sso/start`, style: "justify-content:center" }, icon("shieldCheck"), `Sign in with ${methods.sso.label}`) : null,
      methods.sso && methods.password ? h("div", { class: "muted", style: "text-align:center;font-size:12.5px" }, "or") : null,
      methods.password ? h("div", { style: "display:flex;flex-direction:column;gap:8px" },
        h("label", { for: "signin-email", class: "sr-only" }, "Email"), email,
        h("label", { for: "signin-password", class: "sr-only" }, "Password"), password) : null,
      err,
      methods.password ? h("button", { class: methods.sso ? "btn" : "btn primary", type: "submit" }, "Continue") : null,
      h("p", { class: "muted", style: "font-size:12.5px;margin:0" }, methods.password ? "You'll be asked for a code from your authenticator app next." : "Your organisation's own login and security checks apply."),
      methods.key ? h("button", { class: "btn ghost sm", type: "button", onclick: keyForm }, methods.keyEmergencyOnly ? "Emergency access" : "Use an access key instead") : null);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!methods.password) return;
      err.textContent = "";
      const r = await send({ email: email.value, password: password.value });
      if (r.error) { err.textContent = r.error; password.select(); return; }
      codeStep(r);
    });
    (methods.password ? email : form.querySelector("a"))?.focus();
  }

  // ── Command palette ───────────────────────────────────────────────────────

  function openPalette() {
    if (document.getElementById("palette")) return;
    const input = h("input", { placeholder: "Go to a page, find an agent, or search events…", "aria-label": "Command", id: "palette-input" });
    const list = h("ul", { role: "listbox" });
    let items = [];
    let sel = 0;
    const commands = () => [
      ...ROUTES.map((r) => ({ label: `Go to ${r.label}`, icon: r.icon, run: () => go(r.id) })),
      ...agentList().map((a) => a.frozen
        ? { label: `Unfreeze ${a.name}`, icon: "play", hint: "Agent", run: () => unfreeze(a.name) }
        : { label: `Freeze ${a.name}`, icon: "snow", hint: "Agent", run: () => freeze(a.name) }),
      ...agentList().map((a) => ({ label: `Activity for ${a.name}`, icon: "activity", hint: "Agent", run: () => go("activity", { agent: a.name, kind: "all", q: "", session: "" }) })),
      { label: "Verify evidence now", icon: "shieldCheck", run: serverVerify },
      { label: "Timestamp new entries now", icon: "anchor", run: anchorNow },
      { label: "Export evidence", icon: "download", run: exportEvidence },
      { label: "Download auditor report (PDF)", icon: "file", run: downloadReport },
      { label: "Edit policy", icon: "policy", run: () => { go("settings"); editPolicy(); } },
      ...state.workspaces.filter((w) => w.id !== state.workspace).map((w) => ({ label: `Switch to workspace ${w.name || w.id}`, icon: "agents", hint: "Workspace", run: () => switchWorkspace(w.id) })),
      { label: "Send test alert", icon: "bell", run: testAlerts },
      { label: "Toggle light / dark theme", icon: "sun", run: toggleTheme },
    ];
    const draw = () => {
      const q = input.value.trim().toLowerCase();
      items = commands().filter((c) => !q || c.label.toLowerCase().includes(q));
      if (q.length >= 2) {
        items.push(...state.chain.filter((e) => `${describe(e).title} ${e.subjectId} ${e.seal.hash} #${e.seal.seq}`.toLowerCase().includes(q)).slice(-6).reverse()
          .map((e) => ({ label: `#${e.seal.seq} ${describe(e).title} · ${e.subjectId}`, icon: describe(e).icon, hint: "Event", run: () => openDetail(e.seal.seq) })));
      }
      sel = Math.min(sel, Math.max(0, items.length - 1));
      clear(list);
      items.forEach((c, i) => list.append(h("li", { role: "option", "aria-selected": i === sel ? "true" : "false", onclick: () => runItem(i), onmousemove: () => { if (sel !== i) { sel = i; draw(); } } },
        icon(c.icon), c.label, c.hint ? h("span", { class: "hint" }, c.hint) : null)));
      if (!items.length) list.append(h("li", { "aria-disabled": "true" }, "No matches"));
    };
    const close = () => { scrim.remove(); box.remove(); };
    const runItem = (i) => { const c = items[i]; close(); if (c) c.run(); };
    input.addEventListener("input", () => { sel = 0; draw(); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { sel = Math.min(items.length - 1, sel + 1); draw(); e.preventDefault(); }
      if (e.key === "ArrowUp") { sel = Math.max(0, sel - 1); draw(); e.preventDefault(); }
      if (e.key === "Enter") runItem(sel);
      if (e.key === "Escape") close();
    });
    const scrim = h("div", { class: "scrim palette-scrim", onclick: close });
    const box = h("div", { class: "palette", id: "palette", role: "dialog", "aria-modal": "true", "aria-label": "Command palette" }, input, list);
    document.body.append(scrim, box);
    draw();
    input.focus();
  }

  // ── Global wiring ─────────────────────────────────────────────────────────

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
    if (e.key === "Escape" && state.selectedSeq != null && !document.querySelector(".modal, .palette")) closeDetail();
    if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement?.tagName ?? "") && shellBuilt) { e.preventDefault(); openPalette(); }
  });
  window.addEventListener("hashchange", () => { closeDetail(); readRoute(); state.page = 0; render(); document.getElementById("page")?.focus({ preventScroll: true }); window.scrollTo(0, 0); });
  // Countdowns and relative times update in place. A full re-render here would
  // replace buttons under the pointer and swallow clicks.
  setInterval(() => {
    for (const el of document.querySelectorAll("[data-countdown]")) {
      const a = state.approvals.get(el.dataset.countdown);
      if (a) el.textContent = countdown(a);
    }
    for (const el of document.querySelectorAll("[data-timer]")) {
      const a = state.approvals.get(el.dataset.timer);
      if (a) el.style.width = `${(Math.max(0, Date.parse(a.expiresAt) - Date.now()) / (Date.parse(a.expiresAt) - Date.parse(a.requestedAt))) * 100}%`;
    }
    for (const el of document.querySelectorAll("[data-ago]")) el.textContent = ago(el.dataset.ago);
  }, 1000);
  matchMedia("(prefers-color-scheme: light)").addEventListener?.("change", (e) => {
    if (!load("witness.theme")) { document.documentElement.dataset.theme = e.matches ? "light" : "dark"; render(); }
  });

  readRoute();
  boot();
})();
