import fs from "node:fs";
import path from "node:path";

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

  // 4. Proposal (flat and folder)
  fs.copyFileSync(path.join(rootDir, "proposal", "index.html"), path.join(targetDir, "proposal.html"));
  copyDir(path.join(rootDir, "proposal"), path.join(targetDir, "proposal"));

  // 5. Front page and not-found page
  fs.copyFileSync(path.join(rootDir, "home", "index.html"), path.join(targetDir, "home.html"));
  fs.copyFileSync(path.join(rootDir, "404.html"), path.join(targetDir, "404.html"));

  // 5b. Privacy page, robots.txt, sitemap.xml and the images and video the front page uses
  fs.copyFileSync(path.join(rootDir, "privacy", "index.html"), path.join(targetDir, "privacy.html"));
  copyDir(path.join(rootDir, "privacy"), path.join(targetDir, "privacy"));
  fs.copyFileSync(path.join(rootDir, "robots.txt"), path.join(targetDir, "robots.txt"));
  fs.copyFileSync(path.join(rootDir, "sitemap.xml"), path.join(targetDir, "sitemap.xml"));
  copyDir(path.join(rootDir, "assets"), path.join(targetDir, "assets"));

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
    // Protective headers on every response: no framing (clickjacking), no MIME sniffing, no referrer leaks.
    {
      src: "/(.*)",
      headers: {
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      },
      continue: true,
    },
    { src: "/", dest: "/home.html" },
    { src: "/console", status: 308, headers: { Location: "/console/" } },
    { src: "/dashboard", status: 308, headers: { Location: "/console/" } },
    { src: "/demo", status: 308, headers: { Location: "/console/" } },
    { src: "/classic", status: 308, headers: { Location: "/console/" } },
    { src: "/verifier", dest: "/verifier.html" },
    { src: "/brief", dest: "/brief.html" },
    { src: "/proposal", dest: "/proposal.html" },
    { src: "/privacy", dest: "/privacy.html" },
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
