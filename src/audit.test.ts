import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AuditEntry, SealedEntry } from "./contract.ts";
import {
  GENESIS,
  canonical,
  memorySink,
  record,
  seal,
  verifyChain,
} from "./audit.ts";

const entry = (n: number): AuditEntry => ({
  traceId: `trace_${n}`,
  at: new Date(Date.UTC(2026, 7, 11, 9, n)).toISOString(),
  subjectId: "user_1",
  tenantId: "tenant_1",
  operation: "ask",
  summary: `question ${n}`,
  sources: [{ documentId: "doc_1", label: "Finance Policy" }],
  outcome: "ok",
});

async function chainOf(count: number): Promise<SealedEntry[]> {
  const out: SealedEntry[] = [];
  for (let i = 0; i < count; i++) out.push(await seal(entry(i), out[i - 1] ?? null));
  return out;
}

// ─── The point of the whole thing ────────────────────────────────────────────

describe("tampering cannot be done quietly", () => {
  it("a clean chain verifies", async () => {
    const result = await verifyChain(await chainOf(5));
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.length, 5);
  });

  it("editing an entry's content breaks it, and names where", async () => {
    const chain = await chainOf(5);
    // The realistic attack: not forging a hash, just changing what happened.
    chain[2] = { ...chain[2]!, summary: "something far less awkward" };

    const result = await verifyChain(chain);
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.brokenAt, 2);
      assert.match(result.reason, /altered/i);
    }
  });

  it("changing the outcome is caught, not just the question", async () => {
    const chain = await chainOf(3);
    chain[1] = { ...chain[1]!, outcome: "insufficient" };
    const result = await verifyChain(chain);
    assert.equal(result.ok, false);
  });

  it("removing an entry is caught", async () => {
    const chain = await chainOf(5);
    chain.splice(2, 1);
    const result = await verifyChain(chain);
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.brokenAt, 2);
      assert.match(result.reason, /missing or reordered/i);
    }
  });

  it("reordering two entries is caught", async () => {
    const chain = await chainOf(5);
    const a = chain[1]!;
    chain[1] = chain[3]!;
    chain[3] = a;
    assert.equal((await verifyChain(chain)).ok, false);
  });

  it("dropping a source from the record is caught", async () => {
    const chain = await chainOf(3);
    chain[0] = { ...chain[0]!, sources: [] };
    assert.equal((await verifyChain(chain)).ok, false);
  });

  it("an empty chain is valid, not an error", async () => {
    const result = await verifyChain([]);
    assert.equal(result.ok, true);
  });
});

// ─── Sealing ─────────────────────────────────────────────────────────────────

describe("sealing", () => {
  it("the first entry links to GENESIS", async () => {
    const [first] = await chainOf(1);
    assert.equal(first!.seal.seq, 0);
    assert.equal(first!.seal.prevHash, GENESIS);
  });

  it("each entry links to the hash of the one before", async () => {
    const chain = await chainOf(3);
    assert.equal(chain[1]!.seal.prevHash, chain[0]!.seal.hash);
    assert.equal(chain[2]!.seal.prevHash, chain[1]!.seal.hash);
  });

  it("identical content in different chains gets different hashes", async () => {
    const a = await seal(entry(1), null);
    const b = await seal(entry(1), await seal(entry(0), null));
    assert.notEqual(a.seal.hash, b.seal.hash);
  });
});

describe("canonical serialisation", () => {
  it("key order does not change the result", () => {
    assert.equal(canonical({ b: 1, a: 2 }), canonical({ a: 2, b: 1 }));
  });

  it("nested key order does not change it either", () => {
    assert.equal(canonical({ x: { b: 1, a: 2 } }), canonical({ x: { a: 2, b: 1 } }));
  });

  it("array order does change it", () => {
    assert.notEqual(canonical([1, 2]), canonical([2, 1]));
  });

  it("an absent field and an undefined field are the same", () => {
    assert.equal(canonical({ a: 1, b: undefined }), canonical({ a: 1 }));
  });
});

describe("querying the record", () => {
  it("filters by subject and paginates", async () => {
    const sink = memorySink();
    for (let i = 0; i < 5; i++) {
      await record(sink, { ...entry(i), subjectId: i < 3 ? "user_a" : "user_b" });
    }

    const page = await sink.query!({ subjectId: "user_a", limit: 2 });
    assert.equal(page.entries.length, 2);
    assert.equal(page.nextCursor, "2");

    const rest = await sink.query!({ subjectId: "user_a", cursor: page.nextCursor, limit: 2 });
    assert.equal(rest.entries.length, 1);
    assert.equal(rest.nextCursor, undefined);
  });
});
