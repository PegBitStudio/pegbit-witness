import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const distDir = path.join(rootDir, "dist");

console.log("[Build] Staging static production assets into dist/...");

// Ensure clean dist directory
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  const entries = fs.readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

// 1. Copy root index.html to dist/index.html and dist/dashboard.html
fs.copyFileSync(path.join(rootDir, "index.html"), path.join(distDir, "index.html"));
fs.copyFileSync(path.join(rootDir, "index.html"), path.join(distDir, "dashboard.html"));

// 2. Copy verifier, brief, proposal directories and flat html aliases
copyDir(path.join(rootDir, "verifier"), path.join(distDir, "verifier"));
fs.copyFileSync(path.join(rootDir, "verifier", "index.html"), path.join(distDir, "verifier.html"));

copyDir(path.join(rootDir, "brief"), path.join(distDir, "brief"));
fs.copyFileSync(path.join(rootDir, "brief", "index.html"), path.join(distDir, "brief.html"));

copyDir(path.join(rootDir, "proposal"), path.join(distDir, "proposal"));
fs.copyFileSync(path.join(rootDir, "proposal", "index.html"), path.join(distDir, "proposal.html"));

// 3. Copy demo data if exists
if (fs.existsSync(path.join(rootDir, "data", "demo"))) {
  copyDir(path.join(rootDir, "data", "demo"), path.join(distDir, "demo"));
}

console.log("[Build] Successfully staged assets into dist/:");
console.log("  - dist/index.html (CRO Dashboard)");
console.log("  - dist/verifier/index.html (Air-Gapped Verifier)");
console.log("  - dist/brief/index.html (Executive Fact Sheet)");
console.log("  - dist/proposal/index.html (Enterprise Proposal)");
console.log("  - dist/demo/ (Evidence logs)");
