/**
 * PegBit Witness — Auditor report (PDF).
 *
 * A self-contained PDF an auditor or examiner can file: what the AI agents
 * did, what Witness stopped, who approved what, policy changes, and the state
 * of the evidence, with the hashes needed to verify it independently.
 *
 * No PDF library: a small writer for text, rules and tables using the
 * standard Helvetica and Courier fonts, so it works in air-gapped installs.
 */

import { canonical, sha256 } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";
import type { Workspace } from "./workspace.ts";

// ── A minimal PDF writer ───────────────────────────────────────────────────

type Font = "F1" | "F2" | "F3"; // Helvetica, Helvetica-Bold, Courier
const PAGE_W = 595.28, PAGE_H = 841.89, MARGIN = 54;

/** Approximate glyph widths (per 1000 em) for wrapping Helvetica text. */
function textWidth(s: string, size: number, font: Font): number {
  if (font === "F3") return s.length * 0.6 * size;
  let w = 0;
  for (const ch of s) {
    if ("il.,:;'|!".includes(ch)) w += 0.28;
    else if ("fjrtI()[] ".includes(ch)) w += 0.33;
    else if ("mwMW".includes(ch)) w += 0.85;
    else if (ch >= "A" && ch <= "Z") w += 0.68;
    else w += 0.54;
  }
  return w * size * (font === "F2" ? 1.04 : 1);
}

/** PDF standard fonts use WinAnsi: keep Latin-1, translate common symbols, replace the rest. */
function pdfText(s: string): string {
  const mapped = s
    .replace(/[→⇒]/g, "->").replace(/[·•]/g, "-").replace(/[–—]/g, "-")
    .replace(/[“”]/g, '"').replace(/[‘’]/g, "'").replace(/…/g, "...").replace(/✓/g, "OK").replace(/✕|✖/g, "X");
  let out = "";
  for (const ch of mapped) {
    const c = ch.codePointAt(0)!;
    out += c < 32 ? " " : c > 255 ? "?" : ch;
  }
  return out.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

class PdfDoc {
  private pages: string[][] = [];
  private y = 0;
  private ops: string[] = [];
  readonly footer: string;

  constructor(footer: string) {
    this.footer = footer;
    this.newPage();
  }

  private newPage(): void {
    this.ops = [];
    this.pages.push(this.ops);
    this.y = PAGE_H - MARGIN;
  }

  private ensure(height: number): void {
    if (this.y - height < MARGIN + 24) this.newPage();
  }

  private draw(text: string, x: number, size: number, font: Font, rgb = "0.08 0.11 0.16"): void {
    this.ops.push(`BT ${rgb} rg /${font} ${size} Tf ${x.toFixed(2)} ${this.y.toFixed(2)} Td (${pdfText(text)}) Tj ET`);
  }

  private wrap(text: string, width: number, size: number, font: Font): string[] {
    const lines: string[] = [];
    for (const para of String(text ?? "").split("\n")) {
      let line = "";
      for (const word of para.split(/\s+/)) {
        const next = line ? `${line} ${word}` : word;
        if (textWidth(next, size, font) <= width) { line = next; continue; }
        if (line) lines.push(line);
        // Break words longer than the line (hashes, URLs).
        let w = word;
        while (textWidth(w, size, font) > width) {
          let cut = Math.max(1, Math.floor((w.length * width) / textWidth(w, size, font)));
          while (cut > 1 && textWidth(w.slice(0, cut), size, font) > width) cut--;
          lines.push(w.slice(0, cut));
          w = w.slice(cut);
        }
        line = w;
      }
      lines.push(line);
    }
    return lines;
  }

  title(text: string, sub: string): void {
    this.draw("PEGBIT WITNESS", MARGIN, 9, "F2", "0.36 0.37 0.94");
    this.y -= 26;
    this.draw(text, MARGIN, 22, "F2");
    this.y -= 18;
    for (const l of this.wrap(sub, PAGE_W - 2 * MARGIN, 10.5, "F1")) { this.draw(l, MARGIN, 10.5, "F1", "0.35 0.4 0.47"); this.y -= 14; }
    this.y -= 6;
    this.rule();
  }

  heading(text: string): void {
    this.ensure(48);
    this.y -= 18;
    this.draw(text, MARGIN, 13.5, "F2");
    this.y -= 8;
    this.rule();
  }

  paragraph(text: string, size = 10, font: Font = "F1", rgb?: string): void {
    for (const l of this.wrap(text, PAGE_W - 2 * MARGIN, size, font)) {
      this.ensure(size + 4);
      this.y -= size + 4;
      this.draw(l, MARGIN, size, font, rgb);
    }
    this.y -= 4;
  }

  rule(): void {
    this.ops.push(`0.85 0.88 0.92 RG 0.6 w ${MARGIN} ${this.y.toFixed(2)} m ${PAGE_W - MARGIN} ${this.y.toFixed(2)} l S`);
    this.y -= 10;
  }

  /** Key figures in two columns. */
  facts(pairs: [string, string][]): void {
    const col = (PAGE_W - 2 * MARGIN) / 2;
    for (let i = 0; i < pairs.length; i += 2) {
      this.ensure(30);
      this.y -= 14;
      pairs.slice(i, i + 2).forEach(([label], j) => this.draw(label.toUpperCase(), MARGIN + j * col, 7.5, "F2", "0.45 0.5 0.58"));
      this.y -= 13;
      pairs.slice(i, i + 2).forEach(([, value], j) => this.draw(value, MARGIN + j * col, 11, "F2"));
      this.y -= 4;
    }
    this.y -= 4;
  }

  /** A table with wrapped cells; widths are fractions of the text width. */
  table(header: string[], rows: string[][], widths: number[], mono: number[] = []): void {
    const total = PAGE_W - 2 * MARGIN;
    const cols = widths.map((w) => w * total);
    const drawRow = (cells: string[], bold: boolean) => {
      const wrapped = cells.map((c, i) => this.wrap(c, cols[i]! - 6, 8.5, bold ? "F2" : mono.includes(i) ? "F3" : "F1"));
      const height = Math.max(...wrapped.map((w) => w.length)) * 11 + 6;
      this.ensure(height + (bold ? 0 : 0));
      const top = this.y;
      wrapped.forEach((lines, i) => {
        let x = MARGIN;
        for (let k = 0; k < i; k++) x += cols[k]!;
        this.y = top;
        for (const l of lines) {
          this.y -= 11;
          this.draw(l, x, 8.5, bold ? "F2" : mono.includes(i) ? "F3" : "F1", bold ? "0.35 0.4 0.47" : undefined);
        }
      });
      this.y = top - height;
      this.ops.push(`0.9 0.92 0.95 RG 0.4 w ${MARGIN} ${(this.y + 2).toFixed(2)} m ${PAGE_W - MARGIN} ${(this.y + 2).toFixed(2)} l S`);
    };
    drawRow(header, true);
    for (const r of rows) drawRow(r, false);
    this.y -= 8;
  }

  /** Serialise to PDF bytes. */
  toBuffer(): Buffer {
    const objects: string[] = [];
    const add = (body: string) => { objects.push(body); return objects.length; };
    const catalog = add("");
    const pagesObj = add("");
    const f1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
    const f2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
    const f3 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");
    const pageIds: number[] = [];
    this.pages.forEach((ops, i) => {
      const footer = `BT 0.45 0.5 0.58 rg /F1 7.5 Tf ${MARGIN} 30 Td (${pdfText(`${this.footer}   |   Page ${i + 1} of ${this.pages.length}`)}) Tj ET`;
      const stream = [...ops, footer].join("\n");
      const content = add(`<< /Length ${Buffer.byteLength(stream, "latin1")} >>\nstream\n${stream}\nendstream`);
      pageIds.push(add(`<< /Type /Page /Parent ${pagesObj} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R /F3 ${f3} 0 R >> >> /Contents ${content} 0 R >>`));
    });
    objects[catalog - 1] = `<< /Type /Catalog /Pages ${pagesObj} 0 R >>`;
    objects[pagesObj - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

    let out = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    const offsets: number[] = [];
    objects.forEach((body, i) => {
      offsets.push(Buffer.byteLength(out, "latin1"));
      out += `${i + 1} 0 obj\n${body}\nendobj\n`;
    });
    const xref = Buffer.byteLength(out, "latin1");
    out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
    out += `trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R /Info << /Producer (PegBit Witness) >> >>\nstartxref\n${xref}\n%%EOF\n`;
    return Buffer.from(out, "latin1");
  }
}

// ── The report ──────────────────────────────────────────────────────────────

const fmt = (iso: string) => iso.replace("T", " ").slice(0, 19) + " UTC";
/** Table cells: the title page says all times are UTC. */
const cell = (iso: string) => iso.replace("T", " ").slice(0, 19);
const short = (h: string | undefined, n = 16) => (h ? `${h.slice(0, n)}...` : "-");
const NAMES: Record<string, string> = {
  "containment.defense_evasion": "Evidence tampering",
  "containment.self_modification": "Self-modification",
  "containment.persistence": "Persistence attempt",
  "containment.spawn": "Background job",
  "taint.sensitive_action_after_injection": "Action after prompt injection",
  "policy.secret_access": "Credential access",
  "exfiltration.secret_in_outbound": "Secret in outbound message",
  "exfiltration.unapproved_destination": "Unapproved destination",
  "decoy.credential_used": "Decoy credential used",
  "enforcement.approval_required": "Approval refused",
  "enforcement.agent_frozen": "Agent frozen",
  "policy.tool_not_allowed": "Tool outside policy",
  "risk.mass_delete": "Deletes many files",
  "risk.locks_files": "Encrypts files",
  "risk.download_and_run": "Runs a downloaded program",
  "risk.hidden_command": "Runs a scrambled command",
  "risk.upload": "Sends data out by command",
  "risk.clears_log": "Clears an activity log",
  "risk.opens_to_everyone": "Opens a system to everyone",
  "risk.deletes": "Deletes something",
  "risk.changes_access": "Changes access rights",
  "risk.shares_with_everyone": "Shares with everyone",
  "risk.payment": "Moves money",
  "risk.private_text_in_link": "Private text in a web address",
  "policy.command_not_approved": "Command not on the approved list",
  "policy.important_file": "Touches an important file",
  "identity.agent_name_not_allowed": "Borrowed agent name",
  "limits.rate_exceeded": "Rate limit",
  "limits.session_budget": "Session budget",
  "limits.permissions_expired": "Permissions expired",
  "anomaly.new_tool": "Unusual behaviour",
};

export async function buildAuditorReport(w: Workspace, period: { from?: string; to?: string } = {}): Promise<Buffer> {
  const from = period.from ? Date.parse(period.from) : -Infinity;
  const to = period.to ? Date.parse(period.to) : Infinity;
  if (Number.isNaN(from) || Number.isNaN(to)) throw Object.assign(new Error("from and to must be dates"), { status: 400 });

  const counts = { entries: 0, allowed: 0, blocked: 0, injections: 0, requested: 0, approved: 0, denied: 0, timedOut: 0, frozen: 0, released: 0, vendor: 0, policy: 0 };
  const threats: string[][] = [];
  const oversight: string[][] = [];
  const containment: string[][] = [];
  const pendingApprovals = new Map<string, SealedEntry>();
  let first: SealedEntry | undefined, last: SealedEntry | undefined, head: SealedEntry | undefined;

  for await (const e of w.store.all()) {
    head = e;
    const t = Date.parse(e.at);
    if (t < from || t > to) continue;
    first ??= e;
    last = e;
    counts.entries++;
    const top = e.security?.findings?.[0];
    switch (e.operation) {
      case "tool_call_authorized": {
        counts.allowed++;
        const by = e.actionMetadata?.humanApproval?.approverId;
        const req = pendingApprovals.get(`${e.traceId}|${e.actionMetadata?.toolName}`);
        if (by && req) {
          counts.approved++;
          oversight.push([cell(req.at), e.subjectId, e.actionMetadata?.toolName ?? "", "Approved", by]);
          pendingApprovals.delete(`${e.traceId}|${e.actionMetadata?.toolName}`);
        }
        break;
      }
      case "tool_call_blocked": {
        counts.blocked++;
        const refusal = e.security?.findings?.find((f) => f.rule === "enforcement.approval_required");
        const req = pendingApprovals.get(`${e.traceId}|${e.actionMetadata?.toolName}`);
        if (refusal && req) {
          const timedOut = /no response/.test(refusal.description);
          timedOut ? counts.timedOut++ : counts.denied++;
          oversight.push([cell(req.at), e.subjectId, e.actionMetadata?.toolName ?? "", timedOut ? "Timed out (refused)" : "Denied", refusal.description.replace(/^Approval refused by /, "")]);
          pendingApprovals.delete(`${e.traceId}|${e.actionMetadata?.toolName}`);
        }
        const main = e.security?.findings?.find((f) => f.rule !== "enforcement.approval_required") ?? top;
        if (threats.length < 300) threats.push([cell(e.at), e.subjectId, `Blocked ${e.actionMetadata?.toolName ?? ""}`, NAMES[main?.rule ?? ""] ?? main?.rule ?? "", `#${e.seal.seq}`]);
        break;
      }
      case "content_ingested":
        if (e.outcome === "flagged") {
          counts.injections++;
          if (threats.length < 300) threats.push([cell(e.at), e.subjectId, "Prompt injection detected", e.sources?.[0]?.documentId ?? "", `#${e.seal.seq}`]);
        }
        break;
      case "approval_requested":
        counts.requested++;
        pendingApprovals.set(`${e.traceId}|${e.actionMetadata?.toolName}`, e);
        break;
      case "agent_frozen":
        counts.frozen++;
        containment.push([cell(e.at), e.subjectId, "Frozen", top?.description ?? e.summary, `#${e.seal.seq}`]);
        break;
      case "agent_unfrozen":
        counts.released++;
        containment.push([cell(e.at), e.subjectId, "Released", e.summary, `#${e.seal.seq}`]);
        break;
      case "vendor_event":
        counts.vendor++;
        break;
      case "policy_changed":
        if ((e.metadata as { change?: string } | undefined)?.change !== "initial") counts.policy++;
        break;
    }
  }

  const verification = await w.verify();
  const anchors = await w.readAnchors();
  const versions = await w.policyHistory();
  const policy = w.publicPolicy();
  const generatedAt = new Date().toISOString();
  const periodText = `${period.from ? fmt(new Date(from).toISOString()) : first ? fmt(first.at) : "-"}  to  ${period.to ? fmt(new Date(to).toISOString()) : last ? fmt(last.at) : "-"}`;
  const reportId = (await sha256(canonical({ w: w.id, generatedAt, head: head?.seal.hash ?? null }))).slice(0, 12).toUpperCase();

  const doc = new PdfDoc(`Witness audit report ${reportId} - ${w.name} - generated ${fmt(generatedAt)}`);
  doc.title("AI Evidence & Assurance Report", `${w.name} - tenant ${policy.tenantId}${policy.systemId ? `, system ${policy.systemId}` : ""}. Period ${periodText}. Generated ${fmt(generatedAt)} from the Witness evidence chain; report ${reportId}; policy version ${w.policyVersion}. All times are UTC.`);

  doc.heading("1. Summary");
  doc.paragraph(verification.ok
    ? `The evidence chain verified intact: every entry's seal and link was recomputed and matches, and ${verification.anchors.length} public timestamp anchor(s) match the entries they cover.`
    : "VERIFICATION FAILED. The evidence chain or a timestamp anchor does not match. Treat this record as altered until investigated; details in section 2.", 10.5, "F2", verification.ok ? "0.07 0.45 0.3" : "0.75 0.15 0.15");
  doc.facts([
    ["Sealed entries in period", String(counts.entries)],
    ["Tool calls allowed", String(counts.allowed)],
    ["Actions blocked before running", String(counts.blocked)],
    ["Prompt injections detected", String(counts.injections)],
    ["Human approvals requested", String(counts.requested)],
    ["Approved / denied / timed out", `${counts.approved} / ${counts.denied} / ${counts.timedOut}`],
    ["Agents frozen / released", `${counts.frozen} / ${counts.released}`],
    ["Policy changes", String(counts.policy)],
    ["Vendor events imported", String(counts.vendor)],
    ["Entries not yet timestamped", String(verification.unanchoredEntries)],
  ]);

  doc.heading("2. Evidence integrity");
  doc.paragraph(`Chain check: ${verification.chain.ok ? `passed for all ${verification.chain.totalEntries} entries` : `FAILED - ${(verification.chain as { failureReason?: string }).failureReason ?? "mismatch"}`}. Each entry's hash covers its contents and the previous entry's hash, so editing, removing or reordering any entry is detectable.`);
  doc.paragraph(`Head of chain: entry #${head?.seal.seq ?? "-"}, hash ${head?.seal.hash ?? "-"}`, 8.5, "F3");
  if (anchors.length) {
    doc.table(["Entries", "Timestamp authority", "Anchored at", "Merkle root", "Check"],
      anchors.slice(-40).map((a) => {
        const check = verification.anchors.find((x) => x.batchId === a.receipt.batchId);
        return [`#${a.receipt.firstSeq}-#${a.receipt.lastSeq}`, a.receipt.tsaAuthority + (a.publicTsa ? "" : " (local mock: not independent)"), fmt(a.receipt.anchoredAt), short(a.receipt.merkleRoot, 24), check?.ok ? "Matches" : `FAILED ${check?.reason ?? ""}`];
      }),
      [0.13, 0.27, 0.18, 0.27, 0.15], [3]);
    if (anchors.length > 40) doc.paragraph(`${anchors.length - 40} earlier anchors omitted; all were verified.`, 8.5);
  } else {
    doc.paragraph("No public timestamp anchors yet: chain integrity is verifiable, but not yet independently timestamped.");
  }

  doc.heading("3. Security events");
  if (threats.length) {
    doc.table(["Time", "Agent", "Event", "Reason / source", "Entry"], threats, [0.18, 0.21, 0.21, 0.3, 0.1]);
    if (counts.blocked + counts.injections > threats.length) doc.paragraph(`Showing the first ${threats.length}; ${counts.blocked + counts.injections - threats.length} more are in the evidence export.`, 8.5);
  } else doc.paragraph("No actions were blocked and no prompt injections were detected in this period.");

  doc.heading("4. Human oversight");
  doc.paragraph("Sensitive actions after untrusted input wait for a named person. No answer within the timeout is a refusal. Each decision is sealed with the decider's identity as entered.");
  if (oversight.length) doc.table(["Requested", "Agent", "Action", "Outcome", "Decided by"], oversight.slice(0, 300), [0.18, 0.21, 0.16, 0.17, 0.28]);
  else doc.paragraph("No approvals were requested in this period.");

  doc.heading("5. Containment");
  if (containment.length) doc.table(["Time", "Agent", "Action", "Reason", "Entry"], containment.slice(0, 200), [0.18, 0.21, 0.1, 0.41, 0.1]);
  else doc.paragraph("No agents were frozen in this period.");

  doc.heading("6. Policy");
  doc.paragraph(`Current version ${w.policyVersion}. Untrusted input before a sensitive action: ${policy.untrustedSensitiveAction === "block" ? "blocked" : "needs a person's approval"}. Auto-freeze after ${policy.escalation.maxViolations} serious refusals within ${Math.round(policy.escalation.windowSec / 60)} minutes. ${policy.decoyCount} decoy credential(s) planted (values not shown).`);
  doc.table(["Agent", "Allowed tools", "Limits"],
    Object.entries(policy.agents).map(([name, a]) => [name, a.allowedTools.join(", "), [
      a.mayReadSecrets ? "may read credentials" : "no credential access",
      a.maySpawn ? "may start background jobs" : "background jobs need approval",
      a.mayModifyConfig ? "may edit its configuration" : "cannot edit its own rules",
      a.maxActionsPerMinute ? `${a.maxActionsPerMinute}/min` : "",
      a.maxActionsPerSession ? `${a.maxActionsPerSession}/session` : "",
      a.validUntil ? `valid until ${a.validUntil.slice(0, 10)}` : "",
    ].filter(Boolean).join("; ")]),
    [0.2, 0.4, 0.4]);
  if (versions.length) {
    doc.table(["Version", "Changed at", "By", "Reason", "Policy hash"],
      versions.slice(-30).map((v) => [`v${v.version}`, fmt(v.at), v.actor, v.reason, short(v.policyHash)]),
      [0.09, 0.2, 0.18, 0.33, 0.2], [4]);
  }

  doc.heading("7. How to verify this independently");
  doc.paragraph("1. Export the evidence and anchors from the Witness Console (Evidence & integrity -> Export evidence).");
  doc.paragraph("2. Open them in the offline Witness verifier on any computer, with no Witness server, account or internet connection. It recomputes every entry's hash and every link.");
  doc.paragraph("3. Confirm the head-of-chain hash above matches, and check each anchor's timestamp token against the timestamp authority's public certificate (RFC 3161).");

  doc.heading("8. Scope and limitations");
  doc.paragraph("This report summarises evidence recorded by PegBit Witness. It supports, but is not, a certification, audit opinion, legal advice or a determination of compliance with any law or standard. Witness records and controls only AI activity routed through it; vendor events are imported from the vendor's own export and were not observed or controllable by Witness. Approver identities are as entered at decision time unless single sign-on is configured.", 9, "F1", "0.35 0.4 0.47");

  return doc.toBuffer();
}
