// The optional "a newer Witness exists" notice, and the public release list it reads.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compareVersions, parseFeed, UpdateChecker } from "./updates.ts";
import { WitnessServer } from "./server.ts";
import { buildReleaseFeed } from "../scripts/release-feed.js";

const repo = path.resolve(import.meta.dirname, "..");
const starter = JSON.parse(fs.readFileSync(path.join(repo, "deploy/hosting/policy.default.json"), "utf-8"));
const feed = {
  releases: [
    { version: "1.2.0", date: "2026-11-12", notes: ["Older"] },
    { version: "1.3.0", date: "2026-11-13", upgrade: "Upgrading from 1.2.0: nothing to change.", notes: ["My account page", "QR code"] },
    { version: "1.10.0", date: "2026-12-01", notes: ["Ten"] },
    { version: "1.11.0-rc.1", notes: ["A candidate"] },
  ],
};
const reply = (body: unknown, status = 200) => async () => new Response(JSON.stringify(body), { status });

describe("version order", () => {
  it("compares numbers, not text, and puts a release candidate before its release", () => {
    assert.equal(compareVersions("1.10.0", "1.9.0"), 1);
    assert.equal(compareVersions("1.2.0", "1.2.0"), 0);
    assert.equal(compareVersions("1.3.0", "1.10.0"), -1);
    assert.equal(compareVersions("1.4.0-rc.1", "1.4.0"), -1);
    assert.equal(compareVersions("1.4.0", "1.4.0-rc.1"), 1);
    assert.equal(compareVersions("2.0.0", "1.99.99"), 1);
  });
});

describe("reading the release list", () => {
  it("keeps only newer releases, oldest first, and says which is latest", () => {
    const r = parseFeed(feed, "1.2.0");
    assert.deepEqual(r.releases.map((x) => x.version), ["1.3.0", "1.10.0"]);
    assert.equal(r.latest, "1.10.0");
    assert.equal(r.releases[0]!.upgrade, "Upgrading from 1.2.0: nothing to change.");
    assert.deepEqual(parseFeed(feed, "1.10.0").releases, []);
  });

  it("offers a release candidate only to someone already running one", () => {
    assert.ok(!parseFeed(feed, "1.10.0").releases.some((x) => x.version.includes("-")));
    assert.ok(parseFeed(feed, "1.10.0-rc.1").releases.length >= 1);
  });

  it("ignores bad entries, strips control characters, and refuses a list that is not a list", () => {
    const r = parseFeed({ releases: [{ version: "not-a-version" }, { version: "9.9.9", notes: ["fine\u0000text\nnext", 7, "x".repeat(900)], upgrade: "a".repeat(2000), date: "yesterday" }] }, "1.0.0");
    assert.equal(r.releases.length, 1);
    assert.ok(!/[\u0000-\u001f]/.test(r.releases[0]!.notes[0]!));
    assert.ok(r.releases[0]!.notes.every((n) => n.length <= 300));
    assert.ok(r.releases[0]!.upgrade!.length <= 400);
    assert.equal(r.releases[0]!.date, undefined);
    assert.throws(() => parseFeed({ nope: true }, "1.0.0"), /not in the expected form/);
    assert.throws(() => parseFeed(null, "1.0.0"));
  });
});

describe("the checker", () => {
  it("does nothing, not even a network call, unless it is switched on", async () => {
    let calls = 0;
    const c = new UpdateChecker({ enabled: false, current: "1.2.0", fetch: (async () => { calls++; return new Response("{}"); }) as typeof fetch });
    c.start();
    const s = await c.checkNow();
    c.stop();
    assert.equal(calls, 0);
    assert.equal(s.enabled, false);
    assert.equal(s.updateAvailable, false);
  });

  it("sends only a plain request: the program name with the version, nothing about who you are", async () => {
    const seen: { url: string; headers: Record<string, string> }[] = [];
    const c = new UpdateChecker({
      enabled: true, current: "1.2.0", url: "https://example.test/releases.json",
      fetch: (async (url: unknown, init: RequestInit) => { seen.push({ url: String(url), headers: init.headers as Record<string, string> }); return new Response(JSON.stringify(feed)); }) as typeof fetch,
    });
    const s = await c.checkNow();
    assert.equal(s.updateAvailable, true);
    assert.equal(s.latest, "1.10.0");
    assert.equal(seen.length, 1);
    assert.equal(seen[0]!.url, "https://example.test/releases.json");
    assert.deepEqual(Object.keys(seen[0]!.headers).sort(), ["Accept", "User-Agent"]);
    assert.equal(seen[0]!.headers["User-Agent"], "PegBit-Witness/1.2.0");
  });

  it("looks at most once a minute, so 'Check now' cannot hammer the list", async () => {
    let calls = 0;
    const c = new UpdateChecker({ enabled: true, current: "1.2.0", url: "https://example.test/r.json", fetch: (async () => { calls++; return new Response(JSON.stringify(feed)); }) as typeof fetch });
    await c.checkNow();
    await c.checkNow();
    await c.checkNow();
    assert.equal(calls, 1);
  });

  it("turns a failure into a plain message, says it once in the log, and never throws", async () => {
    const lines: string[] = [];
    let n = 0;
    const c = new UpdateChecker({ enabled: true, current: "1.2.0", url: "https://example.test/r.json", log: (l) => lines.push(l), fetch: (async () => { n++; return new Response("nope", { status: 503 }); }) as typeof fetch });
    const s = await c.checkNow();
    assert.match(s.error!, /answered 503/);
    assert.equal(s.updateAvailable, false);
    assert.equal(lines.length, 1);
    const bad = new UpdateChecker({ enabled: true, current: "1.2.0", url: "https://example.test/r.json", fetch: (async () => new Response("<html>not json</html>")) as typeof fetch });
    assert.ok((await bad.checkNow()).error);
    const offline = new UpdateChecker({ enabled: true, current: "1.2.0", url: "https://example.test/r.json", fetch: (async () => { throw new Error("getaddrinfo ENOTFOUND"); }) as typeof fetch });
    assert.match((await offline.checkNow()).error!, /ENOTFOUND/);
    void n;
  });

  it("refuses an address that is not https (except on this machine)", async () => {
    const c = new UpdateChecker({ enabled: true, current: "1.2.0", url: "http://example.test/r.json", fetch: reply(feed) as unknown as typeof fetch });
    assert.match((await c.checkNow()).error!, /must start with https/);
    const local = new UpdateChecker({ enabled: true, current: "1.2.0", url: "http://127.0.0.1:1/r.json", fetch: reply(feed) as unknown as typeof fetch });
    assert.equal((await local.checkNow()).error, undefined);
  });
});

describe("the update notice on the server", () => {
  const make = (updateCheck?: ConstructorParameters<typeof WitnessServer>[0]["updateCheck"]) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "witness-upd-"));
    return new WitnessServer({
      workspaces: [{ id: "acme", dataDir: path.join(root, "a"), policy: { ...starter, tenantId: "acme" }, keys: [{ role: "operator", key: "operator-key-0123456789", name: "ops" }, { role: "auditor", key: "auditor-key-0123456789", name: "aud" }] }],
      port: 0, anchorIntervalSec: 0, offlineTsa: true, apiKey: "admin-key-0123456789abcdef", log: () => {}, ...(updateCheck ? { updateCheck } : {}),
    });
  };
  const get = (base: string, route: string, key?: string, method = "GET") => fetch(base + route, { method, headers: key ? { Authorization: `Bearer ${key}` } : {} });

  it("is off by default: it says so and makes no network call", async () => {
    const s = make();
    const base = `http://127.0.0.1:${(await s.start()).port}`;
    try {
      const r = await get(base, "/api/update", "operator-key-0123456789");
      const body = await r.json() as { enabled: boolean; updateAvailable: boolean; current: string };
      assert.equal(r.status, 200);
      assert.equal(body.enabled, false);
      assert.equal(body.updateAvailable, false);
      assert.ok(body.current);
    } finally { await s.stop(); }
  });

  it("when on, tells operators and administrators about a newer version, and nobody else", async () => {
    let calls = 0;
    const s = make({ enabled: true, version: "1.2.0", url: "http://127.0.0.1:9/releases.json", fetch: (async () => { calls++; return new Response(JSON.stringify(feed)); }) as typeof fetch });
    const base = `http://127.0.0.1:${(await s.start()).port}`;
    try {
      assert.equal((await get(base, "/api/update")).status, 401);
      assert.equal((await get(base, "/api/update", "auditor-key-0123456789")).status, 403, "a read-only person is not asked to update");
      // Nothing has been looked up yet (the first look comes after start-up). Ask now.
      const checked = await get(base, "/api/update/check", "operator-key-0123456789", "POST");
      const body = await checked.json() as { enabled: boolean; updateAvailable: boolean; latest: string; releases: { version: string; notes: string[] }[] };
      assert.equal(checked.status, 200);
      assert.equal(body.enabled, true);
      assert.equal(body.updateAvailable, true);
      assert.equal(body.latest, "1.10.0");
      assert.deepEqual(body.releases.map((r) => r.version), ["1.3.0", "1.10.0"]);
      assert.equal(calls, 1);
      const again = await get(base, "/api/update", "admin-key-0123456789abcdef");
      assert.equal(((await again.json()) as { latest: string }).latest, "1.10.0");
      assert.equal(calls, 1, "reading the status does not look again");
      assert.equal((await get(base, "/api/update/check", "auditor-key-0123456789", "POST")).status, 403);
    } finally { await s.stop(); }
  });
});

describe("the public release list built from the changelog", () => {
  const sample = `# Changelog\n\n## [Unreleased]\n\nNothing yet.\n\n## [2.0.0] - 2026-12-01\n\n**Upgrading from 1.9.0:** read the notes first.\n\n### Added\n- **Big thing.** It does a lot, with \`code\` and a [link](https://example.test). More words follow here.\n- Small thing.\n\n## [1.9.0] - 2026-11-20\n\n### Fixed\n- A fix.\n`;

  it("lists each released version with its date, an upgrade note and plain notes", () => {
    const f = buildReleaseFeed(sample);
    assert.deepEqual(f.releases.map((r: { version: string }) => r.version), ["2.0.0", "1.9.0"]);
    assert.equal(f.releases[0].date, "2026-12-01");
    assert.equal(f.releases[0].upgrade, "Upgrading from 1.9.0: read the notes first.");
    assert.ok(!f.releases[0].notes.join(" ").match(/[*`\[]/), "no markdown left");
    assert.equal(f.releases[0].notes[0], "Big thing. It does a lot, with code and a link.");
    assert.equal(f.releases[1].upgrade, undefined);
  });

  it("matches the real changelog: the newest entry is the version in package.json", () => {
    const f = buildReleaseFeed(fs.readFileSync(path.join(repo, "CHANGELOG.md"), "utf-8"));
    const pkg = JSON.parse(fs.readFileSync(path.join(repo, "package.json"), "utf-8")) as { version: string };
    assert.equal(f.releases[0].version, pkg.version);
    for (const r of f.releases) {
      assert.ok(r.notes.every((n: string) => n.length <= 220 && !/[*`]/.test(n)));
      assert.ok(!JSON.stringify(r).includes("sha256:"), "the list never says which image to run");
    }
    // The server accepts exactly this file.
    assert.ok(parseFeed(f, "0.0.1").releases.length >= 1);
  });
});

describe("the published release list stays in step with the changelog", () => {
  it("the build script is valid, and dist/releases.json is what the changelog produces", async () => {
    const { spawnSync } = await import("node:child_process");
    const check = spawnSync(process.execPath, ["--check", path.join(repo, "scripts/build-static.js")], { encoding: "utf-8" });
    assert.equal(check.status, 0, check.stderr);
    const built = JSON.parse(fs.readFileSync(path.join(repo, "dist/releases.json"), "utf-8"));
    const fresh = buildReleaseFeed(fs.readFileSync(path.join(repo, "CHANGELOG.md"), "utf-8"));
    assert.deepEqual(built, fresh, "run `npm run build` after changing CHANGELOG.md");
  });
});
