// A writer that is killed on purpose by tamper-bench.ts. It acknowledges an entry on stdout only AFTER the
// entry has been appended (and synced to disk), so the parent knows exactly which entries were promised.
import { record } from "../src/audit.ts";
import { FileAppendSink } from "../src/storage.ts";

const file = process.argv[2];
if (!file) throw new Error("usage: writer-child.ts <evidence.jsonl>");
const sink = new FileAppendSink({ filePath: file });
for (let i = 0; ; i++) {
  const sealed = await record(sink, {
    traceId: `crash-${i}`, at: new Date().toISOString(), subjectId: "bench", tenantId: "bench", operation: "file_modified",
    summary: `entry ${i} ${"x".repeat(200 + (i % 50) * 20)}`, outcome: "ok",
  });
  process.stdout.write(`ACK ${sealed.seal.seq}\n`);
}
