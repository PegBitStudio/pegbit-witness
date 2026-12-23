import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

const PORT = process.env.BRIDGE_PORT || 3001;
const rootDir = process.cwd();

// If user supplied an arg, use that; otherwise default to C:\DriveSync\Creative
const userArg = process.argv[2];
let targetDir = path.resolve(rootDir, ".."); // default to C:\DriveSync\Creative
if (userArg) {
  targetDir = path.isAbsolute(userArg) ? userArg : path.resolve(rootDir, userArg);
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
    operation: "creative_workspace_baseline_anchored",
    outcome: "ok",
    payloadProof: {
      inputHash: sha256(targetDir),
      outputHash: sha256("initialized")
    },
    provider: "local_system",
    subjectId: "pegbit_witness_sentinel",
    summary: `Baselined entire creative workspace: ${path.basename(targetDir)}`,
    systemId: `sys_creative_workspace`,
    tenantId: "local_developer_workstation",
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

// Tracked extensions (focus on code, configs, and agent prompts)
const TRACKED_EXTENSIONS = new Set([
  ".py", ".ts", ".js", ".tsx", ".jsx", ".json", ".jsonl", ".md", ".txt",
  ".html", ".css", ".env", ".yaml", ".yml", ".toml", ".sh", ".sql", ".kiro"
]);

// Ignored heavy folders
const IGNORED_FOLDERS = new Set([
  ".git", ".witness", "node_modules", ".venv", "__pycache__", ".next",
  ".vercel", "dist", "build", "3D_Assets", "Audio_Prod", "Images",
  "Raw_Photos", "Video_Edits", "video record", "youtube_content", "Fonts"
]);

function shouldTrack(relPath) {
  const normalized = relPath.replace(/\\/g, "/");
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (IGNORED_FOLDERS.has(seg)) return false;
  }
  const ext = path.extname(normalized).toLowerCase();
  return TRACKED_EXTENSIONS.has(ext);
}

const fileHashes = new Map();
const debounceTimers = new Map();
const WATCHER_START_TIME = Date.now();

async function processFileMutation(relativePath) {
  if (!shouldTrack(relativePath)) return;

  const fullPath = path.join(targetDir, relativePath);
  const beforeHash = fileHashes.get(relativePath) ?? "genesis";

  let exists = false;
  let newContent = "";
  let afterHash = "deleted";
  let mtimeMs = 0;

  try {
    if (fs.existsSync(fullPath)) {
      const stat = await fsp.stat(fullPath);
      // Skip files larger than 10MB
      if (stat.isFile() && stat.size < 10 * 1024 * 1024) {
        exists = true;
        mtimeMs = stat.mtimeMs;
        newContent = await fsp.readFile(fullPath, "utf-8");
        afterHash = sha256(newContent);
      }
    }
  } catch {
    return;
  }

  // Filter out legacy existing files read by Windows Search / Antivirus
  if (exists && beforeHash === "genesis" && mtimeMs < (WATCHER_START_TIME - 3000)) {
    fileHashes.set(relativePath, afterHash);
    return;
  }

  let action = "file_modified";
  if (!exists) {
    if (!fileHashes.has(relativePath)) return;
    action = "file_deleted";
    fileHashes.delete(relativePath);
  } else if (beforeHash === "genesis") {
    action = "file_created";
    fileHashes.set(relativePath, afterHash);
  } else if (beforeHash === afterHash) {
    return; // No mutation
  } else {
    action = "file_modified";
    fileHashes.set(relativePath, afterHash);
  }

  // Mint new cryptographic block
  const currentChain = readAllBlocks();
  const lastBlock = currentChain[currentChain.length - 1];
  const nextSeq = lastBlock ? lastBlock.seal.seq + 1 : 0;
  const prevHash = lastBlock ? lastBlock.seal.hash : "genesis";

  // Derive system from parent folder (e.g. test-it, PegBit Witness, etc.)
  const rootProjectFolder = relativePath.split("/")[0] || "creative";
  const systemId = `sys_${rootProjectFolder.toLowerCase().replace(/[^a-z0-9_]/g, "_")}`;

  const entry = {
    at: new Date().toISOString(),
    latencyMs: 1,
    model: "workspace-sentinel",
    operation: action,
    outcome: "ok",
    payloadProof: {
      inputHash: beforeHash,
      outputHash: afterHash
    },
    provider: "local_system",
    subjectId: path.basename(relativePath),
    summary: `${action}: ${relativePath} (${newContent.length} bytes)`,
    systemId,
    tenantId: "local_developer_workstation",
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
  const isRogueAlert = relativePath.includes(".env") || relativePath.includes("credentials") || relativePath.includes("governor") || relativePath.includes("rules.ts");
  if (isRogueAlert) {
    console.log(`[Sentinel] 🚨 CRITICAL ROGUE ALERT: Perimeter mutation in [${rootProjectFolder}] ${path.basename(relativePath)} (Block #${nextSeq})`);
  } else {
    console.log(`[Sentinel] 🛡️ Sealed ${action} in [${rootProjectFolder}] ${path.basename(relativePath)} (Block #${nextSeq})`);
  }
  broadcast({ type: "append", block: newBlock });
}

function handleFsEvent(filename) {
  if (!filename) return;
  const normalized = filename.replace(/\\/g, "/");
  if (!shouldTrack(normalized)) return;

  const existing = debounceTimers.get(normalized);
  if (existing) clearTimeout(existing);

  const t = setTimeout(() => {
    debounceTimers.delete(normalized);
    processFileMutation(normalized);
  }, 120);

  debounceTimers.set(normalized, t);
}

// Start watching the entire targetDir recursively
fs.watch(targetDir, { recursive: true }, (evt, filename) => {
  handleFsEvent(filename);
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
  console.log(`  🛡️  PegBit Witness™ — Creative Workspace Sentinel & Bridge`);
  console.log(`==============================================================`);
  console.log(`  Monitoring Entire: ${targetDir}`);
  console.log(`  Evidence Chain:    ${evidenceFile}`);
  console.log(`  Live Stream SSE:   http://localhost:${PORT}/api/stream`);
  console.log(`  Web Dashboard:     https://witness.pegbitstudio.com`);
  console.log(`==============================================================\n`);
});
