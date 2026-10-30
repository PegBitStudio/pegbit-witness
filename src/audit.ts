/**
 * AUDIT — the record, and why it is not a log.
 *
 * Every AI deployment already logs. Logs answer "what happened"; they do not
 * answer "has anyone changed what happened", and in the regulated settings
 * Witness is sold into — banking, insurance, healthcare — the second question
 * is the one being asked. A log an administrator can quietly edit is not evidence.
 *
 * So entries are sealed into a chain. Each carries the hash of the one before
 * it, and its own hash covers both its content and that link. Alter an entry,
 * remove one, or reorder two, and every hash after the change stops matching.
 * The tampering is not prevented — nothing here can prevent it — but it becomes
 * impossible to do quietly, which is what "tamper-evident" means.
 *
 * WHAT THIS DOES NOT CLAIM
 *
 * A holder of the store can still discard the tail of the chain and re-seal a
 * shorter one; detecting that needs an external anchor, which is a deployment
 * concern rather than a library one. The guarantee here is narrower and worth
 * stating exactly: no entry can be altered, dropped or reordered *within* a
 * chain without the break being computable by anyone who reads it.
 *
 * WHERE IT IS STORED IS THE HOST'S PROBLEM
 *
 * The core owns the guarantee, the host owns the storage. A sink that appends and reads back is all that is
 * required, so this works over Postgres, S3, or an append-only file without
 * the core knowing which.
 */

import type { AuditEntry, AuditPage, AuditQuery } from "./contract.ts";

/*
 * The two platform globals this file uses, declared rather than imported.
 *
 * Both exist in Node 18+, in edge runtimes and in browsers, but TypeScript
 * only knows that if the project pulls in `@types/node` or the DOM lib. This
 * package has no dependencies and does not target the DOM, and neither should
 * change for a hash. Declaring the exact surface used keeps the package
 * dependency-free and states precisely what it assumes of a host runtime — if
 * a runtime lacks these, the failure is a clear missing global rather than a
 * subtly wrong hash.
 */
declare const TextEncoder: { new (): { encode(input: string): Uint8Array } };
declare const crypto: {
  subtle: { digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer> };
};

// ─────────────────────────────────────────────────────────────────────────────
// THE SEAL
// ─────────────────────────────────────────────────────────────────────────────

export interface Seal {
  /** Position in the chain, from 0. Makes a missing entry visible as a gap. */
  readonly seq: number;
  /** Hash of the previous entry, or GENESIS for the first. */
  readonly prevHash: string;
  /** Hash over this entry's content and `prevHash`. */
  readonly hash: string;
}

/** An entry that has been written into the chain. */
export type SealedEntry = AuditEntry & { readonly seal: Seal };

/** The `prevHash` of the first entry. Distinct from an empty string, which
 *  would let an entry with a missing field look like a valid chain head. */
export const GENESIS = "genesis";

/**
 * Deterministic serialisation, because a hash over `JSON.stringify` is a hash
 * over key insertion order.
 *
 * Two processes building the same entry from the same data can order its keys
 * differently — different code paths, a spread, a parsed round-trip — and the
 * chain would then "break" with nothing wrong. Keys are sorted at every level.
 */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
}

/**
 * SHA-256 over Web Crypto rather than `node:crypto`.
 *
 * Available in Node 18+, in edge runtimes and in browsers, so the core keeps
 * working wherever a host chooses to run it. Async as a result, which is no
 * cost here — writing an audit entry was always going to be.
 */
export async function sha256(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** The hash an entry should carry, given its content and the link before it. */
export async function hashEntry(entry: AuditEntry, seq: number, prevHash: string): Promise<string> {
  return sha256(canonical({ entry, seq, prevHash }));
}

/** Seal an entry onto the end of a chain. */
export async function seal(
  entry: AuditEntry,
  previous: SealedEntry | null
): Promise<SealedEntry> {
  const seq = previous ? previous.seal.seq + 1 : 0;
  const prevHash = previous ? previous.seal.hash : GENESIS;
  return { ...entry, seal: { seq, prevHash, hash: await hashEntry(entry, seq, prevHash) } };
}

// ─────────────────────────────────────────────────────────────────────────────
// VERIFICATION
// ─────────────────────────────────────────────────────────────────────────────

export type ChainCheck =
  | { readonly ok: true; readonly length: number }
  | {
      readonly ok: false;
      /** Index in the supplied list where the chain stops holding. */
      readonly brokenAt: number;
      readonly reason: string;
    };

/**
 * Walk a chain and report the first point it stops holding.
 *
 * Reports the position rather than a bare boolean, because "the record was
 * tampered with" is a very different finding from "the record was tampered
 * with at entry 4,812, on the 3rd of March". The first is an accusation; the
 * second is something an auditor can act on.
 */
export async function verifyChain(entries: readonly SealedEntry[]): Promise<ChainCheck> {
  let previous: SealedEntry | null = null;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    const expectedSeq = previous ? previous.seal.seq + 1 : 0;
    const expectedPrev = previous ? previous.seal.hash : GENESIS;

    if (e.seal.seq !== expectedSeq) {
      return { ok: false, brokenAt: i, reason: `expected seq ${expectedSeq}, found ${e.seal.seq} — an entry is missing or reordered` };
    }
    if (e.seal.prevHash !== expectedPrev) {
      return { ok: false, brokenAt: i, reason: "prevHash does not match the entry before it — the chain was cut or spliced" };
    }

    // Recomputed from the content, so editing a field is caught even when the
    // links still line up.
    const { seal: _seal, ...content } = e;
    const expectedHash = await hashEntry(content as AuditEntry, e.seal.seq, e.seal.prevHash);
    if (expectedHash !== e.seal.hash) {
      return { ok: false, brokenAt: i, reason: "hash does not match the entry's contents — it was altered after sealing" };
    }

    previous = e;
  }

  return { ok: true, length: entries.length };
}

// ─────────────────────────────────────────────────────────────────────────────
// THE SINK
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Storage, supplied by the host.
 *
 * `last` exists because sealing needs the previous link. A host that cannot
 * return it — an eventually-consistent store, say — cannot produce a chain,
 * and should say so rather than silently writing entries that never verify.
 */
export interface AuditSink {
  /** Most recently sealed entry, or null on an empty log. */
  last(): Promise<SealedEntry | null>;
  append(entry: SealedEntry): Promise<void>;
  /** Optional. Without it the host serves `audit()` queries its own way. */
  query?(q: AuditQuery): Promise<AuditPage>;
}

/**
 * Write one entry, sealed onto whatever is already there.
 *
 * Deliberately NOT swallowing failures. An operation that completed without
 * being recorded is exactly what an audit trail exists to make impossible, so
 * the caller is told and decides.
 *
 * For a regulated deployment the correct handling is to fail the operation.
 * The library cannot make that choice on a host's behalf — refusing to answer
 * because a log server blinked is wrong in a low-stakes chatbot and right in a bank.
 */
export async function record(sink: AuditSink, entry: AuditEntry): Promise<SealedEntry> {
  // Reading the tip and appending must be one step per sink, or two concurrent
  // records (parallel tool calls, say) both seal onto the same tip and the
  // second is rejected.
  const previous = recordQueues.get(sink) ?? Promise.resolve();
  const run = previous.then(async () => {
    const sealed = await seal(entry, await sink.last());
    await sink.append(sealed);
    return sealed;
  });
  recordQueues.set(sink, run.then(() => undefined, () => undefined));
  return run;
}

const recordQueues = new WeakMap<AuditSink, Promise<void>>();

// ─────────────────────────────────────────────────────────────────────────────
// IN MEMORY — for tests, and for a host that has not chosen a store yet
// ─────────────────────────────────────────────────────────────────────────────

/**
 * A sink that keeps the chain in memory.
 *
 * Genuinely useful beyond tests: it lets a host wire audit in, watch what gets
 * recorded, and choose a store afterwards — rather than deferring audit until
 * the store question is settled, which is how it ends up never being built.
 * It is not durable, and says so.
 */
export function memorySink(): AuditSink & { entries: readonly SealedEntry[] } {
  const entries: SealedEntry[] = [];
  return {
    entries,
    async last() {
      return entries.length > 0 ? entries[entries.length - 1]! : null;
    },
    async append(entry) {
      entries.push(entry);
    },
    async query(q: AuditQuery = {}) {
      const from = q.from ? Date.parse(q.from) : -Infinity;
      const to = q.to ? Date.parse(q.to) : Infinity;
      const filtered = entries.filter(
        (e) =>
          Date.parse(e.at) >= from &&
          Date.parse(e.at) <= to &&
          (!q.subjectId || e.subjectId === q.subjectId) &&
          (!q.operation || e.operation === q.operation)
      );
      const start = q.cursor ? Number(q.cursor) || 0 : 0;
      const limit = Math.min(Math.max(q.limit ?? 50, 1), 500);
      const page = filtered.slice(start, start + limit);
      const next = start + limit;
      return {
        entries: page,
        ...(next < filtered.length ? { nextCursor: String(next) } : {}),
      };
    },
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// THE OPERATION
// ─────────────────────────────────────────────────────────────────────────────

/**
 * The audit operation, bound to a host's store.
 *
 * The core owns the guarantee — sealing, chaining, verification — and the
 * host owns where the bytes live. `record` is called for you by WitnessClient
 * and the integrations; `query` and `verify` are what an auditor uses afterwards.
 */
export interface Audit {
  /** Append one entry, sealed onto the chain. */
  record(entry: AuditEntry): Promise<SealedEntry>;
  /** Read the record back. Requires a sink that implements `query`. */
  query(q: AuditQuery): Promise<AuditPage>;
  /** Check a run of entries for tampering. */
  verify(entries: readonly SealedEntry[]): Promise<ChainCheck>;
}

export function createAudit(sink: AuditSink): Audit {
  return {
    record: (entry) => record(sink, entry),
    query: async (q) => {
      if (!sink.query) {
        // Better than returning nothing: a caller asking for the record and
        // silently receiving an empty page would conclude nothing happened.
        throw new Error(
          "This audit sink cannot be queried. Supply a sink implementing query(), " +
            "or read the underlying store directly."
        );
      }
      return sink.query(q);
    },
    verify: verifyChain,
  };
}
