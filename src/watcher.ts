/**
 * PegBit Witness — Local Filesystem Sentinel & Agent Flight Recorder
 * 
 * Monitors a local codebase or directory in real-time, tracking every file
 * created, modified, or deleted by AI coding assistants (Gemini, Claude, Cursor, OpenAI).
 * Computes deterministic SHA-256 state hashes and seals the before/after state
 * into a tamper-evident append-only cryptographic evidence chain.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { record, sha256, canonical } from "./audit.ts";
import { FileAppendSink } from "./storage.ts";
import type { AuditSink } from "./audit.ts";
import type { SealedEntry } from "./contract.ts";

export interface WatcherOptions {
  /** Directory to monitor */
  readonly targetDir: string;
  /** Custom AuditSink (default: FileAppendSink at <targetDir>/.witness/evidence.jsonl) */
  readonly sink?: AuditSink;
  /** Storage path for the evidence log if using default sink */
  readonly evidencePath?: string;
  /** Subject / Session Identifier (e.g. 'gemini-agent-session', 'claude-code-dev') */
  readonly subjectId?: string;
  /** Files or directory patterns to ignore (regex or prefixes) */
  readonly ignoredPatterns?: readonly string[];
  /** Callback fired whenever a change is sealed */
  readonly onSealed?: (entry: SealedEntry, details: FileChangeDetail) => void;
}

export interface FileChangeDetail {
  readonly action: "file_created" | "file_modified" | "file_deleted";
  readonly relativePath: string;
  readonly absolutePath: string;
  readonly beforeHash: string;
  readonly afterHash: string;
  readonly linesAdded: number;
  readonly linesRemoved: number;
  readonly byteSize: number;
}

const DEFAULT_IGNORED = [
  ".git",
  ".witness",
  "node_modules",
  "dist",
  "build",
  "__pycache__",
  ".pytest_cache",
  ".vscode",
  ".idea",
  ".DS_Store",
  "package-lock.json",
];

export class WitnessWatcher {
  private targetDir: string;
  private sink: AuditSink;
  private subjectId: string;
  private ignored: string[];
  private onSealed?: (entry: SealedEntry, details: FileChangeDetail) => void;
  private fileHashes = new Map<string, string>();
  private fileContents = new Map<string, string>();
  private fsWatcher: fs.FSWatcher | null = null;
  private debounceTimers = new Map<string, NodeJS.Timeout>();
  private isRunning = false;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(options: WatcherOptions) {
    this.targetDir = path.resolve(options.targetDir);
    this.subjectId = options.subjectId ?? "local_ai_developer";
    this.ignored = [...DEFAULT_IGNORED, ...(options.ignoredPatterns ?? [])];
    this.onSealed = options.onSealed;

    if (options.sink) {
      this.sink = options.sink;
    } else {
      const store = options.evidencePath ?? path.join(this.targetDir, ".witness", "evidence.jsonl");
      this.sink = new FileAppendSink({ filePath: store });
    }
  }

  /**
   * Initializes the initial file baseline hashes and starts the file watcher.
   */
  public async start(): Promise<void> {
    if (this.isRunning) return;

    if (this.sink instanceof FileAppendSink) {
      await this.sink.init();
    }

    // Build baseline snapshot of existing files
    await this.scanDirectoryBaseline(this.targetDir);

    this.fsWatcher = fs.watch(
      this.targetDir,
      { recursive: true },
      (eventType, filename) => {
        if (!filename) return;
        this.handleRawFsEvent(filename.toString());
      }
    );

    this.isRunning = true;
  }

  /**
   * Stops the file watcher and clears active timers.
   */
  public stop(): void {
    if (!this.isRunning) return;

    if (this.fsWatcher) {
      this.fsWatcher.close();
      this.fsWatcher = null;
    }

    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    this.isRunning = false;
  }

  public getTrackedFileCount(): number {
    return this.fileHashes.size;
  }

  /**
   * Recursively scans directory to populate initial baseline hashes.
   */
  private async scanDirectoryBaseline(currentDir: string): Promise<void> {
    const entries = await fsp.readdir(currentDir, { withFileTypes: true });

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relative = path.relative(this.targetDir, fullPath).replace(/\\/g, "/");

      if (this.isIgnored(relative)) continue;

      if (entry.isDirectory()) {
        await this.scanDirectoryBaseline(fullPath);
      } else if (entry.isFile()) {
        try {
          const content = await fsp.readFile(fullPath, "utf-8");
          const hash = await sha256(content);
          this.fileHashes.set(relative, hash);
          this.fileContents.set(relative, content);
        } catch {
          // File might be unreadable / locked
        }
      }
    }
  }

  private isIgnored(relPath: string): boolean {
    const segments = relPath.split("/");
    return segments.some((seg) => this.ignored.includes(seg));
  }

  private handleRawFsEvent(rawRelativePath: string): void {
    const normalized = rawRelativePath.replace(/\\/g, "/");
    if (this.isIgnored(normalized)) return;

    // Debounce rapid multiple writes from text editors or AI tools (150ms window)
    const existingTimer = this.debounceTimers.get(normalized);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }

    const timer = setTimeout(async () => {
      this.debounceTimers.delete(normalized);
      await this.processFileChange(normalized);
    }, 150);

    this.debounceTimers.set(normalized, timer);
  }

  /**
   * Processes a single verified file change and seals it into the audit log.
   * Changes are handled one at a time: two overlapping checks of the same file would
   * otherwise both see the old hash and seal one change twice.
   */
  public processFileChange(relativePath: string): Promise<SealedEntry | null> {
    const result = this.queue.then(() => this.sealFileChange(relativePath));
    this.queue = result.catch(() => undefined);
    return result;
  }

  private async sealFileChange(relativePath: string): Promise<SealedEntry | null> {
    const fullPath = path.join(this.targetDir, relativePath);
    const beforeHash = this.fileHashes.get(relativePath) ?? "genesis";
    const previousContent = this.fileContents.get(relativePath) ?? "";

    let fileExists = false;
    let newContent = "";
    let afterHash = "deleted";
    let byteSize = 0;

    try {
      if (fs.existsSync(fullPath)) {
        const stat = await fsp.stat(fullPath);
        if (stat.isFile()) {
          fileExists = true;
          newContent = await fsp.readFile(fullPath, "utf-8");
          afterHash = await sha256(newContent);
          byteSize = stat.size;
        }
      }
    } catch {
      // transient read error
      return null;
    }

    // Determine Action
    let action: "file_created" | "file_modified" | "file_deleted";

    if (!fileExists) {
      if (!this.fileHashes.has(relativePath)) {
        // Was never tracked and does not exist -> skip
        return null;
      }
      action = "file_deleted";
    } else if (beforeHash === "genesis") {
      action = "file_created";
    } else if (beforeHash === afterHash) {
      // Identical content hash, no real mutation
      return null;
    } else {
      action = "file_modified";
    }

    // Compute Line Diffs
    const beforeLines = previousContent ? previousContent.split("\n") : [];
    const afterLines = newContent ? newContent.split("\n") : [];
    const linesAdded = Math.max(0, afterLines.length - beforeLines.length);
    const linesRemoved = Math.max(0, beforeLines.length - afterLines.length);

    // Update internal state
    if (action === "file_deleted") {
      this.fileHashes.delete(relativePath);
      this.fileContents.delete(relativePath);
    } else {
      this.fileHashes.set(relativePath, afterHash);
      this.fileContents.set(relativePath, newContent);
    }

    const details: FileChangeDetail = {
      action,
      relativePath,
      absolutePath: fullPath,
      beforeHash,
      afterHash,
      linesAdded,
      linesRemoved,
      byteSize,
    };

    const actionLabel = action === "file_created" ? "Created" : action === "file_modified" ? "Modified" : "Deleted";
    const summary = `${actionLabel} '${relativePath}' (+${linesAdded}, -${linesRemoved})`;

    // Seal into cryptographic chain
    const sealed = await record(this.sink, {
      traceId: `trace_fs_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      at: new Date().toISOString(),
      subjectId: this.subjectId,
      tenantId: "local_workstation",
      systemId: "witness_filesystem_sentinel",
      operation: action,
      summary,
      outcome: "success",
      payloadProof: {
        inputHash: beforeHash,
        outputHash: afterHash,
        contextHashes: [await sha256(canonical({ path: relativePath, size: byteSize }))],
      },
      metadata: {
        relativePath,
        linesAdded,
        linesRemoved,
        byteSize,
      },
    });

    if (this.onSealed) {
      this.onSealed(sealed, details);
    }

    return sealed;
  }
}
