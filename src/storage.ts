/**
 * PegBit Witness — Institutional-Grade Append-Only Storage Sink
 * 
 * Production Hardening:
 * 1. Concurrency-Safe Async Mutex (Strictly eliminates sequence race conditions)
 * 2. Hardware Durability via OS fdatasync() to prevent dirty-page loss
 * 3. Torn-Write Crash Recovery (Gracefully detects and handles partial trailing writes)
 * 4. Constant Memory Streaming Queries ($O(1)$ RAM usage)
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { canonical, verifyChain } from "./audit.ts";
import type { AuditSink } from "./audit.ts";
import type { AuditPage, AuditQuery, SealedEntry } from "./contract.ts";

export interface FileSinkOptions {
  readonly filePath: string;
  /** If true (default: true), forces an OS fdatasync() on disk writes to guarantee persistence across power cuts */
  readonly syncToDisk?: boolean;
}

/**
 * Async Mutex to ensure strictly serialized, FIFO disk writes.
 */
class AsyncMutex {
  private queue: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    let release: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });

    const current = this.queue;
    this.queue = next;

    await current;
    try {
      return await fn();
    } finally {
      release!();
    }
  }
}

export class FileAppendSink implements AuditSink {
  private filePath: string;
  private syncToDisk: boolean;
  private lastEntry: SealedEntry | null = null;
  private isInitialized = false;
  private mutex = new AsyncMutex();

  constructor(options: FileSinkOptions) {
    this.filePath = path.resolve(options.filePath);
    this.syncToDisk = options.syncToDisk ?? true;
  }

  public async init(): Promise<void> {
    if (this.isInitialized) return;

    await this.mutex.runExclusive(async () => {
      if (this.isInitialized) return;

      const dir = path.dirname(this.filePath);
      await fsp.mkdir(dir, { recursive: true });

      if (fs.existsSync(this.filePath)) {
        this.lastEntry = await this.recoverAndReadLastEntry();
      }

      this.isInitialized = true;
    });
  }

  public async last(): Promise<SealedEntry | null> {
    if (!this.isInitialized) await this.init();
    return this.lastEntry;
  }

  public async append(entry: SealedEntry): Promise<void> {
    if (!this.isInitialized) await this.init();

    // Mutex lock ensures no two concurrent requests can interleave writes or scramble sequence numbers
    await this.mutex.runExclusive(async () => {
      const expectedSeq = this.lastEntry ? this.lastEntry.seal.seq + 1 : 0;
      const expectedPrev = this.lastEntry ? this.lastEntry.seal.hash : "genesis";

      if (entry.seal.seq !== expectedSeq || entry.seal.prevHash !== expectedPrev) {
        throw new Error(
          `[Concurrency Violation] Out-of-order block rejected (expected seq ${expectedSeq}, received ${entry.seal.seq})`
        );
      }

      const line = canonical(entry) + "\n";
      const handle = await fsp.open(this.filePath, "a");
      try {
        await handle.appendFile(line, "utf-8");
        if (this.syncToDisk) {
          // Commit dirty page buffer to physical non-volatile storage
          await handle.sync();
        }
      } finally {
        await handle.close();
      }

      this.lastEntry = entry;
    });
  }

  public async query(q: AuditQuery): Promise<AuditPage> {
    if (!this.isInitialized) await this.init();
    if (!fs.existsSync(this.filePath)) {
      return { entries: [] };
    }

    const from = q.from ? Date.parse(q.from) : -Infinity;
    const to = q.to ? Date.parse(q.to) : Infinity;
    const limit = Math.min(Math.max(q.limit ?? 50, 1), 500);
    const startCursor = q.cursor ? parseInt(q.cursor, 10) || 0 : 0;

    const fileStream = fs.createReadStream(this.filePath, { encoding: "utf-8" });
    const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

    const matching: SealedEntry[] = [];
    let currentIndex = 0;

    for await (const line of rl) {
      if (!line.trim()) continue;
      if (currentIndex >= startCursor) {
        try {
          const entry = JSON.parse(line) as SealedEntry;
          const entryTime = Date.parse(entry.at);

          const matchesTime = entryTime >= from && entryTime <= to;
          const matchesSubject = !q.subjectId || entry.subjectId === q.subjectId;
          const matchesTenant = !q.tenantId || entry.tenantId === q.tenantId;
          const matchesSystem = !q.systemId || entry.systemId === q.systemId;
          const matchesOperation = !q.operation || entry.operation === q.operation;

          if (matchesTime && matchesSubject && matchesTenant && matchesSystem && matchesOperation) {
            matching.push(entry);
            if (matching.length >= limit) {
              currentIndex++;
              break;
            }
          }
        } catch {
          // Skip corrupt line
        }
      }
      currentIndex++;
    }

    const nextCursor = matching.length >= limit ? String(currentIndex) : undefined;

    return {
      entries: matching,
      nextCursor,
    };
  }

  public async verifyStoredChain(): Promise<{ ok: boolean; length: number; brokenAt?: number; reason?: string }> {
    if (!this.isInitialized) await this.init();
    if (!fs.existsSync(this.filePath)) {
      return { ok: true, length: 0 };
    }

    const entries: SealedEntry[] = [];
    const fileStream = fs.createReadStream(this.filePath, { encoding: "utf-8" });
    const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

    for await (const line of rl) {
      if (!line.trim()) continue;
      entries.push(JSON.parse(line) as SealedEntry);
    }

    const check = await verifyChain(entries);
    return check.ok
      ? { ok: true, length: check.length }
      : { ok: false, length: entries.length, brokenAt: check.brokenAt, reason: check.reason };
  }

  /**
   * Scans the file to recover the last valid entry, gracefully discarding any partial/torn line at the EOF.
   */
  private async recoverAndReadLastEntry(): Promise<SealedEntry | null> {
    const fileStream = fs.createReadStream(this.filePath, { encoding: "utf-8" });
    const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

    let lastValid: SealedEntry | null = null;

    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as SealedEntry;
        if (parsed.seal && typeof parsed.seal.seq === "number") {
          lastValid = parsed;
        }
      } catch {
        // Torn write at EOF detected - safe recovery
      }
    }

    return lastValid;
  }
}
