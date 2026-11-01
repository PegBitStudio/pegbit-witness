import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseCsv, readRecords, importToWitness } from "./vendor-import.ts";
import { WitnessServer } from "./server.ts";

describe("Vendor log import", () => {
  it("parses CSV with quotes, commas and line breaks", () => {
    const rows = parseCsv('CreationTime,UserId,Operation,Detail\r\n2026-10-30T10:00:00Z,ann@bank.example,CopilotInteraction,"Asked about ""Q3"", twice"\n2026-10-30T11:00:00Z,bo@bank.example,FileAccessed,"line one\nline two"\n');
    assert.equal(rows.length, 2);
    assert.equal(rows[0]!.Detail, 'Asked about "Q3", twice');
    assert.equal(rows[1]!.Detail, "line one\nline two");
  });

  it("reads JSON arrays, wrapped JSON and JSON Lines", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-import-"));
    const a = path.join(dir, "a.json"); fs.writeFileSync(a, JSON.stringify({ data: [{ id: 1 }, { id: 2 }] }));
    const b = path.join(dir, "b.jsonl"); fs.writeFileSync(b, '{"id":1}\n{"id":2}\n{"id":3}\n');
    assert.equal(readRecords(a).length, 2);
    assert.equal(readRecords(b).length, 3);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("imports a Microsoft 365-style CSV export end to end, in batches, once", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-import-srv-"));
    const server = new WitnessServer({ dataDir: dir, port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "k", log: () => {}, policy: { tenantId: "bank", tools: {}, agents: {} } });
    const { port } = await server.start();
    try {
      const csv = "CreationTime,UserId,Operation,Workload\n" + Array.from({ length: 25 }, (_, i) => `2026-10-30T10:${String(i).padStart(2, "0")}:00Z,user${i}@bank.example,CopilotInteraction,Copilot`).join("\n");
      const records = parseCsv(csv);
      const opts = { server: `http://127.0.0.1:${port}`, source: "m365-copilot", apiKey: "k", batchSize: 10 };
      assert.deepEqual(await importToWitness(records, opts), { imported: 25, duplicates: 0 });
      assert.deepEqual(await importToWitness(records, opts), { imported: 0, duplicates: 25 });
      const e = (await server.readChain()).find((x) => x.operation === "vendor_event")!;
      assert.equal(e.subjectId, "user0@bank.example");
      assert.match(e.summary, /m365-copilot: CopilotInteraction on Copilot/);
      assert.equal((await server.verify()).ok, true);
      await assert.rejects(importToWitness(records, { ...opts, apiKey: "wrong" }), /HTTP 401/);
    } finally {
      await server.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
