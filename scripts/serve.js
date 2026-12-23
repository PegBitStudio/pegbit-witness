import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { SITE_HEADERS } from "./site-headers.js";

const PORT = process.env.PORT || 3000;
const rootDir = process.cwd();

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".jsonl": "text/plain; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".mp4": "video/mp4"
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  let pathname = decodeURIComponent(url.pathname);

  // Route alias mapping
  if (pathname === "/dashboard" || pathname === "/console") {
    res.writeHead(302, { Location: "/console/" });
    res.end();
    return;
  } else if (pathname === "/") {
    pathname = "/home.html";
  } else if (pathname === "/classic") {
    res.writeHead(308, { Location: "/console/" });
    res.end();
    return;
  } else if (pathname === "/verifier") {
    pathname = "/verifier.html";
  } else if (pathname === "/brief") {
    pathname = "/brief.html";
  } else if (pathname === "/proposal") {
    pathname = "/proposal.html";
  } else if (pathname === "/security") {
    pathname = "/security.html";
  } else if (pathname === "/open-source") {
    pathname = "/open-source.html";
  } else if (pathname === "/terms") {
    pathname = "/terms.html";
  } else if (pathname === "/privacy") {
    pathname = "/privacy.html";
  }

  // Look in dist/ first, then root
  let filePath = path.join(rootDir, "dist", pathname);
  if (!fs.existsSync(filePath)) {
    filePath = path.join(rootDir, pathname);
  }

  // Directory index resolution
  if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
    const indexPath = path.join(filePath, "index.html");
    if (fs.existsSync(indexPath)) {
      filePath = indexPath;
    }
  }

  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<h1>404 Not Found</h1><p>Resource ${pathname} does not exist.</p><p><a href="/">Return to Dashboard</a></p>`);
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || "application/octet-stream";

  res.writeHead(200, {
    ...SITE_HEADERS,
    "Content-Type": contentType,
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-cache"
  });

  const stream = fs.createReadStream(filePath);
  stream.pipe(res);
});

server.listen(PORT, () => {
  console.log(`\n============================================================`);
  console.log(`  🛡️  PegBit Witness™ local server`);
  console.log(`============================================================`);
  console.log(`  Local URL:    http://localhost:${PORT}`);
  console.log(`  Verifier:     http://localhost:${PORT}/verifier`);
  console.log(`  Brief:        http://localhost:${PORT}/brief`);
  console.log(`  Open source:  http://localhost:${PORT}/open-source`);
  console.log(`============================================================\n`);
});
