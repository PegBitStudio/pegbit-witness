import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const PORT = process.env.BRIDGE_PORT || 3001;
const rootDir = process.cwd();

// Prioritized locations to monitor
const CANDIDATE_FILES = [
  path.join(rootDir, ".witness", "evidence.jsonl"),
  path.join(rootDir, "data", ".witness", "evidence.jsonl"),
  path.join(rootDir, "data", "demo", "commercial_credit_evidence.jsonl")
];

function resolveEvidenceFile() {
  for (const p of CANDIDATE_FILES) {
    if (fs.existsSync(p)) return p;
  }
  // Default to root .witness/evidence.jsonl
  const defaultPath = path.join(rootDir, ".witness", "evidence.jsonl");
  fs.mkdirSync(path.dirname(defaultPath), { recursive: true });
  // Seed with sample commercial credit evidence if none exists
  const seedSrc = path.join(rootDir, "data", "demo", "commercial_credit_evidence.jsonl");
  if (fs.existsSync(seedSrc)) {
    fs.copyFileSync(seedSrc, defaultPath);
  } else {
    fs.writeFileSync(defaultPath, "", "utf-8");
  }
  return defaultPath;
}

let targetFile = resolveEvidenceFile();
let lastReadSize = 0;
try {
  lastReadSize = fs.statSync(targetFile).size;
} catch {}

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

function readAllBlocks(filePath) {
  if (!fs.existsSync(filePath)) return [];
  try {
    const raw = fs.readFileSync(filePath, "utf-8");
    return raw
      .trim()
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l));
  } catch (err) {
    console.error("[Bridge] Parse error:", err.message);
    return [];
  }
}

// Watch target file for appends
let isChecking = false;
function checkForAppends() {
  if (isChecking) return;
  isChecking = true;
  try {
    if (!fs.existsSync(targetFile)) {
      isChecking = false;
      return;
    }
    const currentSize = fs.statSync(targetFile).size;
    if (currentSize > lastReadSize) {
      const fd = fs.openSync(targetFile, "r");
      const buffer = Buffer.alloc(currentSize - lastReadSize);
      fs.readSync(fd, buffer, 0, buffer.length, lastReadSize);
      fs.closeSync(fd);
      lastReadSize = currentSize;

      const newLines = buffer
        .toString("utf-8")
        .trim()
        .split("\n")
        .filter((l) => l.trim().length > 0);

      for (const line of newLines) {
        try {
          const block = JSON.parse(line);
          console.log(`[Bridge] 📡 Sealed Block #${block.seal?.seq ?? "?"} broadcasted to ${clients.size} dashboard(s)`);
          broadcast({ type: "append", block });
        } catch (err) {
          console.error("[Bridge] Failed to parse appended line:", err.message);
        }
      }
    } else if (currentSize < lastReadSize) {
      // File was truncated or reset
      lastReadSize = currentSize;
      const fullChain = readAllBlocks(targetFile);
      broadcast({ type: "reset", chain: fullChain });
    }
  } catch (err) {
    console.error("[Bridge] Append check error:", err.message);
  } finally {
    isChecking = false;
  }
}

// Watch both directory and file
const watchDir = path.dirname(targetFile);
if (fs.existsSync(watchDir)) {
  fs.watch(watchDir, (eventType, filename) => {
    if (filename && filename.endsWith(".jsonl")) {
      checkForAppends();
    }
  });
}
// Polling fallback to ensure reliability across all OS filesystems
setInterval(checkForAppends, 600);

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  // CORS Headers
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  // 1. Status
  if (url.pathname === "/api/status") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        ok: true,
        monitoring: targetFile,
        subscribers: clients.size,
        fileSize: fs.existsSync(targetFile) ? fs.statSync(targetFile).size : 0
      })
    );
    return;
  }

  // 2. Fetch full current chain
  if (url.pathname === "/api/chain") {
    const chain = readAllBlocks(targetFile);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, count: chain.length, chain }));
    return;
  }

  // 3. Server-Sent Events (SSE) Stream
  if (url.pathname === "/api/stream") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive"
    });

    clients.add(res);
    console.log(`[Bridge] Dashboard client connected! (Total active: ${clients.size})`);

    // Send initial handshake with full current chain
    const initialChain = readAllBlocks(targetFile);
    res.write(`data: ${JSON.stringify({ type: "init", chain: initialChain, file: path.basename(targetFile) })}\n\n`);

    req.on("close", () => {
      clients.delete(res);
      console.log(`[Bridge] Dashboard client disconnected. (Remaining: ${clients.size})`);
    });
    return;
  }

  // 4. Manual Append Endpoint (for test scripts or external tools)
  if (url.pathname === "/api/append" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try {
        const block = JSON.parse(body);
        fs.appendFileSync(targetFile, JSON.stringify(block) + "\n", "utf-8");
        checkForAppends();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, seq: block.seal?.seq }));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not Found");
});

server.listen(PORT, () => {
  console.log(`\n==============================================================`);
  console.log(`  📡  PegBit Witness™ Local Live Streaming Bridge`);
  console.log(`==============================================================`);
  console.log(`  Bridge SSE URL:  http://localhost:${PORT}/api/stream`);
  console.log(`  Monitoring File: ${targetFile}`);
  console.log(`  Target Web App:  https://witness.pegbitstudio.com`);
  console.log(`==============================================================\n`);
});
