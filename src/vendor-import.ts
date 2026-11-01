/**
 * PegBit Witness — vendor audit-log import client.
 *
 * Reads an export from another AI product (JSON array, JSON Lines or CSV) and
 * sends it to a Witness server in batches, where each record is sealed into
 * the evidence chain once. Field names are mapped on the server, so most
 * vendors' exports work unchanged.
 */

import fs from "node:fs";

/** Parses CSV with quoted fields, escaped quotes and embedded newlines. */
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') quoted = false;
      else field += ch;
      continue;
    }
    if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((c) => c !== "")) rows.push(row);
      row = [];
    } else field += ch;
  }
  row.push(field);
  if (row.some((c) => c !== "")) rows.push(row);
  const [header, ...data] = rows;
  if (!header) return [];
  return data.map((r) => Object.fromEntries(header.map((h, i) => [h.trim(), r[i] ?? ""])));
}

/** Reads records from a .json (array or {data|records|events: [...]}), .jsonl/.ndjson or .csv file. */
export function readRecords(file: string): Record<string, unknown>[] {
  const text = fs.readFileSync(file, "utf-8").replace(/^﻿/, "");
  if (/\.csv$/i.test(file)) return parseCsv(text);
  const trimmed = text.trim();
  if (trimmed.startsWith("[") || (trimmed.startsWith("{") && !/\}\s*\n\s*\{/.test(trimmed))) {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed;
    for (const k of ["data", "records", "events", "items", "value"]) if (Array.isArray(parsed[k])) return parsed[k];
    return [parsed];
  }
  return trimmed.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l));
}

export interface ImportOptions {
  readonly server: string;
  readonly source: string;
  readonly apiKey?: string;
  readonly workspace?: string;
  readonly importedBy?: string;
  readonly batchSize?: number;
  readonly onProgress?: (done: number, total: number) => void;
}

/** Sends records in batches; returns totals. Stops at the first failed batch. */
export async function importToWitness(records: Record<string, unknown>[], o: ImportOptions): Promise<{ imported: number; duplicates: number }> {
  const size = Math.min(o.batchSize ?? 1000, 10_000);
  let imported = 0, duplicates = 0;
  for (let i = 0; i < records.length; i += size) {
    const res = await fetch(`${o.server.replace(/\/+$/, "")}/v1/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(o.apiKey ? { Authorization: `Bearer ${o.apiKey}` } : {}) },
      body: JSON.stringify({ source: o.source, records: records.slice(i, i + size), importedBy: o.importedBy ?? "cli", ...(o.workspace ? { workspace: o.workspace } : {}) }),
    });
    const body = (await res.json().catch(() => ({}))) as { imported?: number; duplicates?: number; error?: string };
    if (!res.ok) throw new Error(`Batch starting at record ${i + 1} failed: HTTP ${res.status} ${body.error ?? ""}`.trim());
    imported += body.imported ?? 0;
    duplicates += body.duplicates ?? 0;
    o.onProgress?.(Math.min(i + size, records.length), records.length);
  }
  return { imported, duplicates };
}
