import fs from "node:fs";
import path from "node:path";
import { SITE_HEADERS } from "./site-headers.js";
import { buildReleaseFeed } from "./release-feed.js";

const rootDir = process.cwd();

console.log("[Build] Staging assets for Vercel Build Output API v3...");

function copyDir(src, dest, skip = () => false) {
  fs.mkdirSync(dest, { recursive: true });
  const entries = fs.readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    if (skip(entry.name)) continue;
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, destPath, skip);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function stageOutput(targetDir) {
  fs.mkdirSync(targetDir, { recursive: true });
  
  // 1. The old "classic" dashboard (root index.html) is retired: /classic redirects to the console.

  // 2. Verifier (flat and folder)
  fs.copyFileSync(path.join(rootDir, "verifier", "index.html"), path.join(targetDir, "verifier.html"));
  copyDir(path.join(rootDir, "verifier"), path.join(targetDir, "verifier"));

  // 3. Brief (flat and folder)
  fs.copyFileSync(path.join(rootDir, "brief", "index.html"), path.join(targetDir, "brief.html"));
  copyDir(path.join(rootDir, "brief"), path.join(targetDir, "brief"));

  // 4. /proposal: forwards old links to the open source page
  fs.copyFileSync(path.join(rootDir, "proposal", "index.html"), path.join(targetDir, "proposal.html"));
  copyDir(path.join(rootDir, "proposal"), path.join(targetDir, "proposal"));

  // 5. Front page and not-found page
  fs.copyFileSync(path.join(rootDir, "home", "index.html"), path.join(targetDir, "home.html"));
  fs.copyFileSync(path.join(rootDir, "404.html"), path.join(targetDir, "404.html"));

  // 5b. Privacy & Terms pages, robots.txt, sitemap.xml and assets
  fs.copyFileSync(path.join(rootDir, "privacy", "index.html"), path.join(targetDir, "privacy.html"));
  copyDir(path.join(rootDir, "privacy"), path.join(targetDir, "privacy"));
  fs.copyFileSync(path.join(rootDir, "terms", "index.html"), path.join(targetDir, "terms.html"));
  copyDir(path.join(rootDir, "terms"), path.join(targetDir, "terms"));
  fs.copyFileSync(path.join(rootDir, "open-source", "index.html"), path.join(targetDir, "open-source.html"));
  copyDir(path.join(rootDir, "open-source"), path.join(targetDir, "open-source"));
  fs.copyFileSync(path.join(rootDir, "security", "index.html"), path.join(targetDir, "security.html"));
  copyDir(path.join(rootDir, "security"), path.join(targetDir, "security"));
  fs.copyFileSync(path.join(rootDir, "robots.txt"), path.join(targetDir, "robots.txt"));
  fs.copyFileSync(path.join(rootDir, "sitemap.xml"), path.join(targetDir, "sitemap.xml"));
  copyDir(path.join(rootDir, "assets"), path.join(targetDir, "assets"));

  // 5c. The public release list Witness servers read to show "a newer version is available".
  fs.writeFileSync(path.join(targetDir, "releases.json"), JSON.stringify(buildReleaseFeed(fs.readFileSync(path.join(rootDir, "CHANGELOG.md"), "utf-8")), null, 2) + "\n", "utf-8");

  // 6. Witness Console (the new dashboard)
  copyDir(path.join(rootDir, "console"), path.join(targetDir, "console"));

  // 7. Demo evidence files only. The generated HTML reports are not published: their wording needs review first.
  if (fs.existsSync(path.join(rootDir, "data", "demo"))) {
    copyDir(path.join(rootDir, "data", "demo"), path.join(targetDir, "demo"), (name) => name.endsWith(".html"));
  }
}

// Target A: Native Vercel Build Output API v3 (.vercel/output/static)
const vercelOutputDir = path.join(rootDir, ".vercel", "output");
const vercelStaticDir = path.join(vercelOutputDir, "static");
stageOutput(vercelStaticDir);

// Write .vercel/output/config.json
const vercelConfig = {
  version: 3,
  routes: [
    // Protective headers on every response (see scripts/site-headers.js): no framing, no outside scripts,
    // no MIME sniffing, no referrer leaks, and HSTS for two years including subdomains.
    {
      src: "/(.*)",
      headers: SITE_HEADERS,
      continue: true,
    },
    { src: "/", dest: "/home.html" },
    { src: "/console", status: 308, headers: { Location: "/console/" } },
    { src: "/dashboard", status: 308, headers: { Location: "/console/" } },
    { src: "/demo", status: 308, headers: { Location: "/console/" } },
    { src: "/classic", status: 308, headers: { Location: "/console/" } },
    { src: "/verifier", dest: "/verifier.html" },
    { src: "/brief", dest: "/brief.html" },
    { src: "/proposal", status: 308, headers: { Location: "/open-source/" } },
    { src: "/privacy", dest: "/privacy.html" },
    { src: "/open-source", dest: "/open-source.html" },
    { src: "/security", dest: "/security.html" },
    { src: "/terms", dest: "/terms.html" },
    { handle: "filesystem" },
    // Anything else is a mistyped address: say so instead of showing the classic dashboard.
    { src: "/(.*)", status: 404, dest: "/404.html" }
  ]
};
fs.writeFileSync(path.join(vercelOutputDir, "config.json"), JSON.stringify(vercelConfig, null, 2), "utf-8");

// Target B: Traditional dist/
stageOutput(path.join(rootDir, "dist"));

// Target C: Traditional public/
stageOutput(path.join(rootDir, "public"));

console.log("[Build] Success! Staged to:");
console.log("  ✔ .vercel/output/static (Build Output API v3)");
console.log("  ✔ .vercel/output/config.json");
console.log("  ✔ dist/");
console.log("  ✔ public/");
