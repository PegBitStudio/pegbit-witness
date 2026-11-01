/**
 * PegBit Witness — Indexed evidence store.
 *
 * Wraps the append-only file sink with a byte-offset index and a cache of the
 * most recent entries, so a workspace with millions of entries can answer
 * "the latest 5,000", "1,000 before entry #N" or "entries #a–#b" without
 * reading the whole log into memory. The index is rebuilt by one streaming
 * pass on start; after that every append updates it.
 *
 * The file itself is unchanged: one canonical JSON entry per line, verifiable
 * by any copy of the verifier.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import { canonical, type AuditSink } from "./audit.ts";
import type { AuditPage, AuditQuery, SealedEntry } from "./contract.ts";
import { FileAppendSink } from "./storage.ts";

export class IndexedEvidenceStore implements AuditSink {
  readonly filePath: string;
  private readonly file: FileAppendSink;
  private readonly tailLimit: number;
  /** Byte offset of each entry's line, by position in the file. */
  private offsets: number[] = [];
  private size = 0;
  private tail: SealedEntry[] = [];

  constructor(filePath: string, tailLimit = 5000) {
    this.filePath = filePath;
    this.file = new FileAppendSink({ filePath });
    this.tailLimit = tailLimit;
  }

  /**
   * Build the index in one streaming pass. `onEntry` sees every entry once,
   * in order, which is how callers restore state without holding the log.
   */
  async init(onEntry?: (e: SealedEntry) => void): Promise<void> {
    await this.file.init();
    this.offsets = [];
    this.tail = [];
    this.size = 0;
    if (!fs.existsSync(this.filePath)) return;

    const stream = fs.createReadStream(this.filePath);
    let carry: Buffer = Buffer.alloc(0);
    let position = 0;
    for await (const chunk of stream as AsyncIterable<Buffer>) {
      const buf = carry.length ? Buffer.concat([carry, chunk]) : chunk;
      let start = 0;
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] !== 0x0a) continue;
        const line = buf.subarray(start, i).toString("utf8").trim();
        if (line) {
          try {
            const entry = JSON.parse(line) as SealedEntry;
            this.offsets.push(position + start);
            this.remember(entry);
            onEntry?.(entry);
          } catch {
            // A torn final write is skipped; verification reports it.
          }
        }
        start = i + 1;
      }
      position += start;
      carry = buf.subarray(start);
    }
    this.size = position + carry.length;
  }

  last(): Promise<SealedEntry | null> {
    return this.file.last();
  }

  async append(entry: SealedEntry): Promise<void> {
    await this.file.append(entry);
    // FileAppendSink writes exactly canonical(entry) + "\n".
    this.offsets.push(this.size);
    this.size += Buffer.byteLength(canonical(entry) + "\n");
    this.remember(entry);
  }

  query(q: AuditQuery): Promise<AuditPage> {
    return this.file.query(q);
  }

  /** Number of entries in the log. */
  count(): number {
    return this.offsets.length;
  }

  /** The most recent `limit` entries, oldest first. */
  recent(limit: number): Promise<SealedEntry[]> {
    const n = this.count();
    return this.range(Math.max(0, n - limit), n - 1);
  }

  /** Entries at positions `from`…`to` (inclusive), oldest first. */
  async range(from: number, to: number): Promise<SealedEntry[]> {
    const n = this.count();
    from = Math.max(0, from);
    to = Math.min(n - 1, to);
    if (to < from) return [];
    // The tail holds between tailLimit and 2×tailLimit of the newest entries.
    const tailStart = n - this.tail.length;
    if (from >= tailStart) return this.tail.slice(from - tailStart, to - tailStart + 1);

    const startByte = this.offsets[from]!;
    const endByte = to + 1 < n ? this.offsets[to + 1]! : this.size;
    const handle = await fsp.open(this.filePath, "r");
    try {
      const buf = Buffer.alloc(endByte - startByte);
      await handle.read(buf, 0, buf.length, startByte);
      return buf.toString("utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as SealedEntry);
    } finally {
      await handle.close();
    }
  }

  /** Every entry in order, streamed: constant memory for any log size. */
  async *all(): AsyncGenerator<SealedEntry> {
    const batch = 2000;
    for (let i = 0; i < this.count(); i += batch) {
      for (const e of await this.range(i, i + batch - 1)) yield e;
    }
  }

  private remember(entry: SealedEntry): void {
    this.tail.push(entry);
    // Trim in bulk: trimming one at a time would make start-up quadratic on large logs.
    if (this.tail.length > this.tailLimit * 2) this.tail = this.tail.slice(-this.tailLimit);
  }
}
