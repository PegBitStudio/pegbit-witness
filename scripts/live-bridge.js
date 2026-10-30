import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

const PORT = process.env.BRIDGE_PORT || 3001;
const rootDir = process.cwd();

// Parse target folder from CLI argument (e.g. node scripts/live-bridge.js "C:\DriveSync\Creative\test-it")
const userArg = process.argv[2];
let targetDir = rootDir;
if (userArg) {
  targetDir = path.isAbsolute(userArg) ? userArg : path.join(rootDir, userArg);
} else {
  // Auto-detect sibling test-it folder if present
  const siblingTestIt = path.join(rootDir, "..", "test-it");
  if (fs.existsSync(siblingTestIt)) {
    targetDir = siblingTestIt;
  }
}

const witnessDir = path.join(targetDir, ".witness");
const evidenceFile = path.join(witnessDir, "evidence.jsonl");

fs.mkdirSync(witnessDir, { recursive: true });

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
}

function sha256(str) {
  return crypto.createHash("sha256").update(str, "utf-8").digest("hex");
}

function hashEntry(entry, seq, prevHash) {
  return sha256(canonical({ entry, seq, prevHash }));
}

function readAllBlocks() {
  if (!fs.existsSync(evidenceFile)) return [];
  try {
    const raw = fs.readFileSync(evidenceFile, "utf-8");
    return raw
      .trim()
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l));
  } catch {
    return [];
  }
}

// Ensure genesis block exists
let chain = readAllBlocks();
if (chain.length === 0) {
  const genesisEntry = {
    at: new Date().toISOString(),
    latencyMs: 1,
    model: "sentinel-flight-recorder",
    operation: "directory_baseline_anchored",
    outcome: "ok",
    payloadProof: {
      inputHash: sha256(targetDir),
      outputHash: sha256("initialized")
    },
    provider: "local_system",
    subjectId: "pegbit_witness_sentinel",
    summary: `Baselined directory: ${path.basename(targetDir)}`,
    systemId: `sys_${path.basename(targetDir).toLowerCase().replace(/[^a-z0-9_]/g, "_")}`,
    tenantId: "local_developer_pc",
    traceId: `trace_genesis_${Date.now().toString(36)}`
  };
  const genesisHash = hashEntry(genesisEntry, 0, "genesis");
  const genesisBlock = {
    ...genesisEntry,
    seal: {
      hash: genesisHash,
      prevHash: "genesis",
      seq: 0
    }
  };
  fs.writeFileSync(evidenceFile, JSON.stringify(genesisBlock) + "\n", "utf-8");
  chain = [genesisBlock];
  console.log(`[Sentinel] Initialized Genesis Block #0 for ${targetDir}`);
}

const clients = new Set();

function broadcast(data) {
  const payload = `data: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) {
    try {
      res.write(payload);
    } catch {
      clients.delete(res);
    }
  }
}

// File state cache for tracking changes
const fileHashes = new Map();
const fileContents = new Map();
const debounceTimers = new Map();

async function scanBaseline(dir) {
  try {
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === ".witness" || entry.name === "node_modules") continue;
      const fullPath = path.join(dir, entry.name);
      const rel = path.relative(targetDir, fullPath).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        await scanBaseline(fullPath);
      } else if (entry.isFile()) {
        try {
          const content = await fsp.readFile(fullPath, "utf-8");
          const hash = sha256(content);
          fileHashes.set(rel, hash);
          fileContents.set(rel, content);
        } catch {}
      }
    }
  } catch {}
}

async function processFileMutation(relativePath) {
  const fullPath = path.join(targetDir, relativePath);
  const beforeHash = fileHashes.get(relativePath) ?? "genesis";
  const prevContent = fileContents.get(relativePath) ?? "";

  let exists = false;
  let newContent = "";
  let afterHash = "deleted";

  try {
    if (fs.existsSync(fullPath)) {
      const stat = await fsp.stat(fullPath);
      if (stat.isFile()) {
        exists = true;
        newContent = await fsp.readFile(fullPath, "utf-8");
        afterHash = sha256(newContent);
      }
    }
  } catch {
    return;
  }

  let action = "file_modified";
  if (!exists) {
    if (!fileHashes.has(relativePath)) return;
    action = "file_deleted";
    fileHashes.delete(relativePath);
    fileContents.delete(relativePath);
  } else if (beforeHash === "genesis") {
    action = "file_created";
    fileHashes.set(relativePath, afterHash);
    fileContents.set(relativePath, newContent);
  } else if (beforeHash === afterHash) {
    return; // No mutation
  } else {
    action = "file_modified";
    fileHashes.set(relativePath, afterHash);
    fileContents.set(relativePath, newContent);
  }

  // Mint new block
  const currentChain = readAllBlocks();
  const lastBlock = currentChain[currentChain.length - 1];
  const nextSeq = lastBlock ? lastBlock.seal.seq + 1 : 0;
  const prevHash = lastBlock ? lastBlock.seal.hash : "genesis";

  const entry = {
    at: new Date().toISOString(),
    latencyMs: 1,
    model: "filesystem-sentinel",
    operation: action,
    outcome: "ok",
    payloadProof: {
      inputHash: beforeHash,
      outputHash: afterHash
    },
    provider: "local_system",
    subjectId: path.basename(relativePath),
    summary: `${action}: ${relativePath} (${newContent.length} bytes)`,
    systemId: `sys_${path.basename(targetDir).toLowerCase().replace(/[^a-z0-9_]/g, "_")}`,
    tenantId: "local_developer_pc",
    traceId: `trace_fs_${Date.now().toString(36)}`
  };

  const sealHash = hashEntry(entry, nextSeq, prevHash);
  const newBlock = {
    ...entry,
    seal: {
      hash: sealHash,
      prevHash,
      seq: nextSeq
    }
  };

  fs.appendFileSync(evidenceFile, JSON.stringify(newBlock) + "\n", "utf-8");
  console.log(`[Sentinel] 🛡️ Sealed ${action} on ${relativePath} (Block #${nextSeq})`);
  broadcast({ type: "append", block: newBlock });
}

function handleFsEvent(filename) {
  if (!filename) return;
  const normalized = filename.replace(/\\/g, "/");
  if (normalized.startsWith(".witness") || normalized.startsWith(".git") || normalized.includes("node_modules")) return;

  const existing = debounceTimers.get(normalized);
  if (existing) clearTimeout(existing);

  const t = setTimeout(() => {
    debounceTimers.delete(normalized);
    processFileMutation(normalized);
  }, 120);

  debounceTimers.set(normalized, t);
}

// Start watching target directory
scanBaseline(targetDir).then(() => {
  console.log(`[Sentinel] Baselined ${fileHashes.size} file(s) in ${targetDir}`);
  fs.watch(targetDir, { recursive: true }, (evt, filename) => {
    handleFsEvent(filename);
  });
});

// HTTP & SSE Server
const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (url.pathname === "/api/status") {
    const currentChain = readAllBlocks();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        ok: true,
        targetDir,
        monitoring: evidenceFile,
        count: currentChain.length,
        subscribers: clients.size
      })
    );
    return;
  }

  if (url.pathname === "/api/chain") {
    const currentChain = readAllBlocks();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, count: currentChain.length, chain: currentChain }));
    return;
  }

  if (url.pathname === "/api/stream") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive"
    });

    clients.add(res);
    console.log(`[Bridge] Dashboard client connected! (Total active: ${clients.size})`);

    const initialChain = readAllBlocks();
    res.write(
      `data: ${JSON.stringify({
        type: "init",
        chain: initialChain,
        dir: targetDir,
        file: path.basename(evidenceFile)
      })}\n\n`
    );

    req.on("close", () => {
      clients.delete(res);
      console.log(`[Bridge] Dashboard client disconnected. (Remaining: ${clients.size})`);
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not Found");
});

server.listen(PORT, () => {
  console.log(`\n==============================================================`);
  console.log(`  🛡️  PegBit Witness™ Sentinel & Live Streaming Bridge`);
  console.log(`==============================================================`);
  console.log(`  Monitoring Folder: ${targetDir}`);
  console.log(`  Evidence Chain:    ${evidenceFile}`);
  console.log(`  Live Stream SSE:   http://localhost:${PORT}/api/stream`);
  console.log(`  Web Dashboard:     https://witness.pegbitstudio.com`);
  console.log(`==============================================================\n`);
});
