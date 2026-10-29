import { describe, it } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import fsp from "node:fs/promises";
import { WitnessWatcher } from "./watcher.ts";
import { memorySink } from "./audit.ts";
import { verifyEvidenceChain } from "./verifier.ts";

describe("Local Filesystem Sentinel & Agent Flight Recorder", () => {
  it("tracks file creation, modification, and deletion into an unbroken evidence chain", async () => {
    const sandboxDir = path.resolve("./data/test_watcher_sandbox");
    await fsp.mkdir(sandboxDir, { recursive: true });

    // Initial baseline file
    const initialFile = path.join(sandboxDir, "initial.txt");
    await fsp.writeFile(initialFile, "Initial content\n", "utf-8");

    const sink = memorySink();
    const sealedEvents: any[] = [];

    const watcher = new WitnessWatcher({
      targetDir: sandboxDir,
      sink,
      subjectId: "test_ai_agent",
      onSealed: (entry, details) => {
        sealedEvents.push({ entry, details });
      },
    });

    await watcher.start();
    try {
      assert.equal(watcher.getTrackedFileCount(), 1);

      // 1. Test File Creation
      const newFile = path.join(sandboxDir, "agent_generated.ts");
      await fsp.writeFile(newFile, "export const add = (a: number, b: number) => a + b;\n", "utf-8");
      const createdRecord = await watcher.processFileChange("agent_generated.ts");

      assert.ok(createdRecord);
      assert.equal(createdRecord.operation, "file_created");
      assert.equal(createdRecord.seal.seq, 0);
      assert.equal(createdRecord.seal.prevHash, "genesis");
      assert.equal(createdRecord.payloadProof?.inputHash, "genesis");

      // 2. Test File Modification
      await fsp.writeFile(
        newFile,
        "export const add = (a: number, b: number) => a + b;\nexport const multiply = (a: number, b: number) => a * b;\n",
        "utf-8"
      );
      const modifiedRecord = await watcher.processFileChange("agent_generated.ts");

      assert.ok(modifiedRecord);
      assert.equal(modifiedRecord.operation, "file_modified");
      assert.equal(modifiedRecord.seal.seq, 1);
      assert.equal(modifiedRecord.seal.prevHash, createdRecord.seal.hash);

      // 3. Test File Deletion
      await fsp.unlink(newFile);
      const deletedRecord = await watcher.processFileChange("agent_generated.ts");

      assert.ok(deletedRecord);
      assert.equal(deletedRecord.operation, "file_deleted");
      assert.equal(deletedRecord.seal.seq, 2);
      assert.equal(deletedRecord.seal.prevHash, modifiedRecord.seal.hash);

      // 4. Verify Cryptographic Integrity of Entire Event Chain
      const allEntries = await sink.query();
      assert.equal(allEntries.entries.length, 3);

      const report = await verifyEvidenceChain(allEntries.entries);
      assert.equal(report.ok, true);
      assert.equal(report.firstSeq, 0);
      assert.equal(report.lastSeq, 2);
    } finally {
      watcher.stop();
      try {
        await fsp.unlink(initialFile);
        await fsp.rmdir(sandboxDir);
      } catch {}
    }
  });
});
