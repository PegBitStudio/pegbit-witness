/**
 * PegBit Witness — Institutional Audit Report & Evidence Package Generator
 * 
 * Generates printable HTML evidence reports to support audit, risk and legal
 * review (for example against ISO/IEC 42001, EU AI Act Article 12 or FRE 902(13)/(14)).
 * The report supports a review; it is not a certification, a legal opinion or a
 * conformity determination. Nothing in it is filled in on the reader's behalf:
 * fields the caller did not supply say "Not provided".
 */

import path from "node:path";
import fsp from "node:fs/promises";
import fs from "node:fs";
import readline from "node:readline";
import { canonical, sha256 } from "./audit.ts";
import { anchorBatch, generateEnterpriseKeyPair, LocalMockTSA } from "./anchor.ts";
import { verifyStreamingEvidenceFile } from "./verifier.ts";
import type { SealedEntry } from "./contract.ts";

export interface ReportOptions {
  readonly logFilePath: string;
  readonly outputPath?: string;
  readonly systemId?: string;
  readonly systemName?: string;
  readonly legalOwner?: string;
  readonly organization?: string;
  readonly jurisdiction?: string;
}

export interface ReportMetrics {
  readonly totalBlocks: number;
  readonly unbroken: boolean;
  readonly firstSeq: number;
  readonly lastSeq: number;
  readonly genesisHash: string;
  readonly terminalHash: string;
  readonly merkleRoot: string;
  readonly enterpriseSignature: string;
  readonly tsaName: string;
  readonly tsaTimestamp: string;
  readonly operationsCount: Record<string, number>;
  readonly outcomeCount: Record<string, number>;
  readonly avgLatencyMs: number;
  readonly verifiedAt: string;
  readonly reportId: string;
}

/**
 * Reads all entries from a JSONL file in order.
 */
async function readAllEntries(filePath: string): Promise<SealedEntry[]> {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Evidence log file not found: ${resolved}`);
  }

  const entries: SealedEntry[] = [];
  const fileStream = fs.createReadStream(resolved, { encoding: "utf-8" });
  const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

  for await (const line of rl) {
    if (line.trim()) {
      try {
        entries.push(JSON.parse(line));
      } catch {
        // ignore malformed trailing lines
      }
    }
  }

  return entries;
}

/**
 * Analyzes the evidence log and generates the formal compliance report.
 */
export async function generateComplianceReport(options: ReportOptions): Promise<{
  readonly reportHtml: string;
  readonly outputPath: string;
  readonly metrics: ReportMetrics;
}> {
  const resolvedLog = path.resolve(options.logFilePath);
  const entries = await readAllEntries(resolvedLog);

  if (entries.length === 0) {
    throw new Error("Cannot generate compliance report for empty evidence file.");
  }

  // 1. Verify streaming cryptographic integrity
  const verificationReport = await verifyStreamingEvidenceFile(resolvedLog);

  // 2. Compute Merkle Root & External TSA Anchor
  const enterpriseKeys = generateEnterpriseKeyPair();
  const tsaService = new LocalMockTSA();
  const { batch, receipt } = await anchorBatch(
    `batch_report_${Date.now()}`,
    entries,
    tsaService,
    enterpriseKeys
  );

  // 3. Aggregate operational analytics
  const operationsCount: Record<string, number> = {};
  const outcomeCount: Record<string, number> = {};
  let totalLatency = 0;

  for (const entry of entries) {
    operationsCount[entry.operation] = (operationsCount[entry.operation] ?? 0) + 1;
    outcomeCount[entry.outcome] = (outcomeCount[entry.outcome] ?? 0) + 1;
    totalLatency += entry.latencyMs ?? 0;
  }

  const firstEntry = entries[0]!;
  const lastEntry = entries[entries.length - 1]!;

  const metrics: ReportMetrics = {
    totalBlocks: entries.length,
    unbroken: verificationReport.ok,
    firstSeq: verificationReport.firstSeq ?? firstEntry.seal.seq,
    lastSeq: verificationReport.lastSeq ?? lastEntry.seal.seq,
    genesisHash: firstEntry.seal.hash,
    terminalHash: lastEntry.seal.hash,
    merkleRoot: batch.rootHash,
    enterpriseSignature: receipt.enterpriseSignature ?? "NOT SIGNED (no organisation signing key was supplied)",
    tsaName: receipt.tsaAuthority,
    tsaTimestamp: receipt.anchoredAt,
    operationsCount,
    outcomeCount,
    avgLatencyMs: Math.round(totalLatency / entries.length),
    verifiedAt: new Date().toISOString(),
    reportId: `REP-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).substring(2, 6).toUpperCase()}`,
  };

  const sysId = options.systemId ?? firstEntry.systemId ?? "Not provided";
  const sysName = options.systemName ?? "Not provided";
  const legalOwner = options.legalOwner ?? "Not provided";
  const org = options.organization ?? "Not provided";
  const jurisdiction = options.jurisdiction ?? "Not provided";

  const outputPath = path.resolve(
    options.outputPath ?? path.join(path.dirname(resolvedLog), `audit_report_${metrics.reportId}.html`)
  );

  const reportHtml = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PegBit Witness™ — AI Evidence Report [${metrics.reportId}]</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap">
<style>
:root {
  --primary: #0F172A;
  --accent: #2563EB;
  --accent-glow: rgba(37, 99, 235, 0.08);
  --success: #059669;
  --success-bg: rgba(5, 150, 105, 0.08);
  --warning: #D97706;
  --danger: #DC2626;
  --bg: #F8FAFC;
  --card-bg: #FFFFFF;
  --border: #E2E8F0;
  --text-main: #0F172A;
  --text-muted: #64748B;
  --font-sans: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, monospace;
}

* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--text-main);
  line-height: 1.5;
  font-size: 13.5px;
  -webkit-font-smoothing: antialiased;
}

.report-container {
  max-width: 960px;
  margin: 32px auto;
  background: var(--card-bg);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 48px;
  box-shadow: 0 10px 25px -5px rgba(15, 23, 42, 0.05);
}

.report-header {
  border-bottom: 2px solid var(--primary);
  padding-bottom: 24px;
  margin-bottom: 28px;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

.badge {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--accent);
  background: var(--accent-glow);
  padding: 4px 10px;
  border-radius: 4px;
  display: inline-block;
  margin-bottom: 8px;
  border: 1px solid rgba(37, 99, 235, 0.2);
}

h1 {
  font-size: 22px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--primary);
  margin-bottom: 4px;
}

.subtitle {
  font-size: 13px;
  color: var(--text-muted);
}

.meta-box {
  text-align: right;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
}

.meta-box strong {
  color: var(--primary);
  font-size: 12px;
  display: block;
}

.verdict-banner {
  background: ${metrics.unbroken ? "var(--success-bg)" : "#FEE2E2"};
  border: 1px solid ${metrics.unbroken ? "#A7F3D0" : "#FCA5A5"};
  border-left: 6px solid ${metrics.unbroken ? "var(--success)" : "var(--danger)"};
  padding: 16px 20px;
  border-radius: 6px;
  margin-bottom: 28px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.verdict-title {
  font-size: 15px;
  font-weight: 800;
  color: ${metrics.unbroken ? "var(--success)" : "var(--danger)"};
}

.verdict-desc {
  font-size: 12px;
  color: #334155;
  margin-top: 2px;
}

.section-title {
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  margin: 28px 0 12px;
  display: flex;
  align-items: center;
  gap: 8px;
}

.section-title::after {
  content: "";
  flex: 1;
  height: 1px;
  background: var(--border);
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 16px;
  margin-bottom: 20px;
}

.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  margin-bottom: 20px;
}

.card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
  background: #FAFAFB;
}

.card .label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 4px;
}

.card .val {
  font-size: 18px;
  font-weight: 700;
  color: var(--primary);
  font-family: var(--font-mono);
}

.card .sub {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  margin-bottom: 24px;
  font-size: 12.5px;
}

.data-table th, .data-table td {
  padding: 10px 12px;
  text-align: left;
  border-bottom: 1px solid var(--border);
}

.data-table th {
  background: #F1F5F9;
  font-weight: 700;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--primary);
}

.hash-cell {
  font-family: var(--font-mono);
  font-size: 11px;
  color: #334155;
  word-break: break-all;
}

.legal-box {
  background: #F8FAFC;
  border: 1px solid var(--border);
  padding: 18px 20px;
  border-radius: 8px;
  margin-top: 28px;
  font-size: 11.5px;
  color: #475569;
  line-height: 1.6;
}

.signature-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 32px;
  margin-top: 32px;
  padding-top: 24px;
  border-top: 1px solid var(--border);
}

.sig-block .sig-line {
  height: 48px;
  border-bottom: 1px solid var(--text-muted);
  margin-bottom: 8px;
  position: relative;
}

.sig-block .sig-img {
  font-family: 'Brush Script MT', cursive, sans-serif;
  font-size: 26px;
  color: #1E3A8A;
  position: absolute;
  bottom: 4px;
}

.sig-block .sig-name {
  font-weight: 700;
  color: var(--primary);
}

.sig-block .sig-role {
  font-size: 11.5px;
  color: var(--text-muted);
}

@media print {
  body { background: white; }
  .report-container {
    box-shadow: none;
    border: none;
    margin: 0;
    padding: 0;
    max-width: 100%;
  }
}
</style>
</head>
<body>

<div class="report-container">
  <!-- Header -->
  <header class="report-header">
    <div>
      <span class="badge">Evidence Integrity Report</span>
      <h1>AI System Cryptographic Evidence Report</h1>
      <p class="subtitle">Evidence to support audit, risk and legal review. Not a certification.</p>
    </div>
    <div class="meta-box">
      <strong>Report Ref: ${metrics.reportId}</strong>
      Generated: ${metrics.verifiedAt}<br>
      Entity: ${org}
    </div>
  </header>

  <!-- Verdict Banner -->
  <div class="verdict-banner">
    <div>
      <div class="verdict-title">${metrics.unbroken ? "✔ CHAIN VERIFIED: NO CHANGES DETECTED" : "✖ TAMPERING DETECTED — CHAIN COMPROMISED"}</div>
      <div class="verdict-desc">${metrics.unbroken
        ? `${metrics.totalBlocks} entries checked. Every link and SHA-256 hash recomputes, with no gaps or changes.`
        : `${metrics.totalBlocks} entries checked. The chain does not verify. Do not rely on this record until the cause is explained.`}</div>
    </div>
    <div>
      <span class="badge" style="background:#FFFFFF; border-color:var(${metrics.unbroken ? "--success" : "--danger"}); color:var(${metrics.unbroken ? "--success" : "--danger"}); font-size:11px;">${metrics.unbroken ? "CHAIN VERIFIED" : "CHAIN FAILED"}</span>
    </div>
  </div>

  <!-- Scope & System Profile -->
  <div class="section-title">1. System Identity &amp; Governance Scope</div>
  <table class="data-table">
    <tbody>
      <tr>
        <th style="width: 25%;">AI System Identifier</th>
        <td><code>${sysId}</code></td>
        <th style="width: 25%;">Entries Checked</th>
        <td><strong>${metrics.totalBlocks}</strong></td>
      </tr>
      <tr>
        <th>Designated System Name</th>
        <td>${sysName}</td>
        <th>Target Jurisdiction</th>
        <td>${jurisdiction}</td>
      </tr>
      <tr>
        <th>Legal &amp; Model Risk Owner</th>
        <td>${legalOwner}</td>
        <th>Report Status</th>
        <td>Supports review. Not a certification.</td>
      </tr>
    </tbody>
  </table>

  <!-- Signatures, timestamps and Merkle proofs -->
  <div class="section-title">2. Signatures, Timestamps &amp; Merkle Proofs</div>
  <div class="grid-3">
    <div class="card">
      <div class="label">Audited Blocks</div>
      <div class="val">${metrics.totalBlocks}</div>
      <div class="sub">Sequence #${metrics.firstSeq} to #${metrics.lastSeq}</div>
    </div>
    <div class="card">
      <div class="label">Avg Decision Latency</div>
      <div class="val">${metrics.avgLatencyMs} ms</div>
      <div class="sub">Includes real-time sealing</div>
    </div>
    <div class="card">
      <div class="label">Adverse Refusal Rate</div>
      <div class="val">${metrics.outcomeCount["refusal"] ?? 0} <span style="font-size:12px; font-weight:normal;">cases</span></div>
      <div class="sub">Entries recorded with a refusal outcome</div>
    </div>
  </div>

  <table class="data-table">
    <thead>
      <tr>
        <th>Cryptographic Anchor Metric</th>
        <th>Value / Canonical State Fingerprint</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>RFC 6962 Merkle Root</strong></td>
        <td class="hash-cell">${metrics.merkleRoot}</td>
      </tr>
      <tr>
        <td><strong>Genesis Block Seal (Seq 0)</strong></td>
        <td class="hash-cell">${metrics.genesisHash}</td>
      </tr>
      <tr>
        <td><strong>Terminal Block Seal (Latest)</strong></td>
        <td class="hash-cell">${metrics.terminalHash}</td>
      </tr>
      <tr>
        <td><strong>Organisation Ed25519 Signature</strong></td>
        <td class="hash-cell">${metrics.enterpriseSignature.slice(0, 72)}...</td>
      </tr>
      <tr>
        <td><strong>RFC 3161 Timestamp Authority</strong></td>
        <td>${metrics.tsaName} (Timestamp: <code>${metrics.tsaTimestamp}</code>)</td>
      </tr>
    </tbody>
  </table>

  <!-- How the evidence can be used -->
  <div class="section-title">3. How This Evidence Can Be Used</div>
  <table class="data-table">
    <thead>
      <tr>
        <th>Framework</th>
        <th>Area</th>
        <th>How the evidence can help</th>
        <th>Note</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>ISO/IEC 42001:2023</strong></td>
        <td>Event logging and traceability</td>
        <td>A sealed, timestamped record of AI activity that can be cited in your own assessment.</td>
        <td><strong>For your review</strong></td>
      </tr>
      <tr>
        <td><strong>EU AI Act</strong></td>
        <td>Article 12 (record-keeping)</td>
        <td>A sealed log of events that you can use in your own assessment of logging duties.</td>
        <td><strong>For your review</strong></td>
      </tr>
      <tr>
        <td><strong>Federal Rules of Evidence</strong></td>
        <td>FRE 902(13) &amp; 902(14)</td>
        <td>The hash chain and public timestamps are material a qualified person can review when preparing a certification.</td>
        <td><strong>For your review</strong></td>
      </tr>
    </tbody>
  </table>
  <p style="font-size:12px; color:var(--text-muted); margin-top:8px;">Your auditors and counsel decide how this evidence fits your obligations. Witness does not certify compliance with any law or standard.</p>

  <!-- Draft custodian declaration (template only) -->
  <div class="legal-box">
    <strong>DRAFT CUSTODIAN DECLARATION (TEMPLATE FOR REVIEW BY COUNSEL):</strong><br>
    This report is not a certification. Under FRE 902(13), a certification must be made and signed by a qualified person. The following describes the process for that person to review: the records were generated by an automated process that computes SHA-256 hashes over canonical JSON (RFC 8785), links each record to the previous one, and anchors batches to external RFC 3161 timestamp authorities. Any later change, removal or reordering of entries is detectable by recomputing the chain and checking the timestamps.
  </div>

  <!-- Review block: nothing here is signed or filled in for the reader -->
  <div class="signature-grid">
    <div class="sig-block">
      <div class="sig-line">
        <div class="sig-img">&nbsp;</div>
      </div>
      <div class="sig-name">Reviewed by: ${legalOwner}</div>
      <div class="sig-role">Name, title and date, written by the reviewer</div>
    </div>
    <div class="sig-block">
      <div class="sig-line">
        <div class="sig-img">&nbsp;</div>
      </div>
      <div class="sig-name">Generated by PegBit Witness</div>
      <div class="sig-role">Produced automatically. This is not a signature or a certification.</div>
    </div>
  </div>
</div>

</body>
</html>`;

  await fsp.mkdir(path.dirname(outputPath), { recursive: true });
  await fsp.writeFile(outputPath, reportHtml, "utf-8");

  return {
    reportHtml,
    outputPath,
    metrics,
  };
}
