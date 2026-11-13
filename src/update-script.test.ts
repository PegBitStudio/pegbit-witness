// The update helper (deploy/update-witness.sh), run against stand-ins for docker, curl and cosign.
// It must never leave a customer half-updated: a failed signature or backup changes nothing, and a failed
// health check puts the old version back.
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const script = path.resolve(import.meta.dirname, "../deploy/update-witness.sh");
const bash = spawnSync("bash", ["--version"], { encoding: "utf-8" });
const hasBash = bash.status === 0;
const DIGEST = `sha256:${"a1".repeat(32)}`;

// ── Stand-ins ───────────────────────────────────────────────────────────────
const DOCKER = `#!/usr/bin/env bash
echo "docker $*" >> "$STUB_LOG"
case "$1" in
  compose)
    shift
    while [ "\${1:-}" = "-f" ] || [ "\${1:-}" = "--env-file" ]; do shift 2; done
    case "$1" in
      version) echo "Docker Compose version v2.29"; exit 0 ;;
      ps) echo "container123"; exit 0 ;;
      up) [ "\${STUB_UP_FAIL:-}" = 1 ] && exit 1; exit 0 ;;
    esac ;;
  pull) [ "\${STUB_PULL_FAIL:-}" = 1 ] && exit 1; exit 0 ;;
  inspect)
    case "$*" in
      *RepoDigests*) echo "ghcr.io/pegbitstudio/witness@${DIGEST}"; exit 0 ;;
      *Mounts*) echo "witness-evidence"; exit 0 ;;
    esac ;;
  run)
    case "$*" in
      *" tar "*) [ "\${STUB_TAR_FAIL:-}" = 1 ] && exit 1
        for a in "$@"; do case "$a" in *:/backup) dir="\${a%:/backup}"; dir="\${dir#-v}";; /backup/*) name="\${a#/backup/}";; esac; done
        for a in "$@"; do case "$a" in *:/backup) printf 'evidence' > "\${a%:/backup}/$name";; esac; done
        exit 0 ;;
      *cosign*|*verify*) [ "\${STUB_VERIFY_FAIL:-}" = 1 ] && exit 1; exit 0 ;;
    esac ;;
esac
exit 0
`;
const COSIGN = `#!/usr/bin/env bash
echo "cosign $*" >> "$STUB_LOG"
[ "\${STUB_VERIFY_FAIL:-}" = 1 ] && exit 1
exit 0
`;
const CURL = `#!/usr/bin/env bash
for a in "$@"; do url="$a"; done
case "$url" in
  *releases.json) cat "$STUB_FEED" ;;
  *) # health: healthy unless the version in .env is the bad one
     if grep -q "^WITNESS_VERSION=$STUB_BAD_VERSION$" .env 2>/dev/null; then exit 22; fi
     echo '{"ok":true,"auth":"required"}' ;;
esac
`;

type Setup = { dir: string; env: NodeJS.ProcessEnv; run(args: string[], extra?: NodeJS.ProcessEnv, input?: string): { code: number | null; out: string }; envText(): string; log(): string };

function setup(envFile = "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n"): Setup {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "witness-update-"));
  const bin = path.join(dir, "bin");
  fs.mkdirSync(bin);
  for (const [name, body] of [["docker", DOCKER], ["cosign", COSIGN], ["curl", CURL]] as const) {
    fs.writeFileSync(path.join(bin, name), body, { mode: 0o755 });
  }
  fs.writeFileSync(path.join(dir, "docker-compose.yml"), "services: {}\n");
  fs.writeFileSync(path.join(dir, ".env"), envFile);
  fs.writeFileSync(path.join(dir, "feed.json"), JSON.stringify({ releases: [{ version: "1.9.0" }, { version: "1.10.0" }, { version: "1.2.0" }, { version: "1.3.0-rc.1" }] }, null, 2));
  const env: NodeJS.ProcessEnv = {
    ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}`, STUB_LOG: path.join(dir, "stub.log"), STUB_FEED: path.join(dir, "feed.json"),
    STUB_BAD_VERSION: "never", WITNESS_UPDATE_POLL: "0", WITNESS_UPDATE_URL: "https://example.test/releases.json",
  };
  return {
    dir, env,
    run(args, extra = {}, input = "") {
      const r = spawnSync("bash", [script, "--wait", "3", ...args], { cwd: dir, env: { ...env, ...extra }, encoding: "utf-8", input, timeout: 60_000 });
      return { code: r.status, out: `${r.stdout}${r.stderr}` };
    },
    envText: () => fs.readFileSync(path.join(dir, ".env"), "utf-8"),
    log: () => (fs.existsSync(path.join(dir, "stub.log")) ? fs.readFileSync(path.join(dir, "stub.log"), "utf-8") : ""),
  };
}
const ups = (log: string) => log.split("\n").filter((l) => / up /.test(l)).length;

describe("update helper", { skip: !hasBash && "bash is not available" }, () => {
  before(() => { assert.ok(fs.readFileSync(script, "utf-8").startsWith("#!/usr/bin/env bash\n"), "the script has Unix line endings"); });

  it("a dry run shows the plan and changes nothing", () => {
    const t = setup();
    const r = t.run(["--dry-run", "1.3.0"]);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Update to:\s+1\.3\.0/);
    assert.match(r.out, /Dry run: nothing was changed/);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
    assert.ok(!/docker pull|compose.* up /.test(t.log()), "no download and no restart");
  });

  it("updates: downloads, checks the signature, backs up, changes only the version, restarts, checks health, logs it", () => {
    const t = setup();
    const r = t.run(["--yes", "1.3.0"]);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Signature is good/);
    assert.match(r.out, /Healthy\./);
    assert.equal(t.envText(), "WITNESS_VERSION=1.3.0\nSECRET_KEY=keep-me\nOTHER=1\n", "only the version line changed");
    const backups = fs.readdirSync(path.join(t.dir, "backups"));
    assert.equal(backups.length, 1);
    assert.ok(fs.statSync(path.join(t.dir, "backups", backups[0]!)).size > 0, "the backup is not empty");
    assert.ok(fs.readdirSync(t.dir).some((f) => f.startsWith(".env.before-update-")), "the old settings are kept");
    assert.match(fs.readFileSync(path.join(t.dir, "update-log.txt"), "utf-8"), /from=1\.2\.0 \| to=1\.3\.0 \|.*\| updated/);
    const log = t.log();
    assert.ok(log.indexOf("cosign verify") < log.indexOf(" tar "), "signature is checked before anything else is touched");
    assert.ok(log.indexOf(" tar ") < log.indexOf(" up "), "the backup is made before the restart");
    assert.equal(ups(log), 1);
  });

  it("can write the exact image fingerprint instead of the version", () => {
    const t = setup("WITNESS_STAGING_DIGEST=sha256:0000\nKEEP=1\n");
    const r = t.run(["--yes", "--var", "WITNESS_STAGING_DIGEST", "--pin", "digest", "1.3.0"]);
    assert.equal(r.code, 0, r.out);
    assert.equal(t.envText(), `WITNESS_STAGING_DIGEST=${DIGEST}\nKEEP=1\n`);
  });

  it("refuses when the signature check fails, and changes nothing", () => {
    const t = setup();
    const r = t.run(["--yes", "1.3.0"], { STUB_VERIFY_FAIL: "1" });
    assert.equal(r.code, 2);
    assert.match(r.out, /signature check FAILED/);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
    assert.ok(!fs.existsSync(path.join(t.dir, "backups")), "no backup, no restart");
    assert.equal(ups(t.log()), 0);
    assert.match(fs.readFileSync(path.join(t.dir, "update-log.txt"), "utf-8"), /REFUSED: signature check failed/);
  });

  it("goes back by itself when the new version is not healthy", () => {
    const t = setup();
    const r = t.run(["--yes", "1.3.0"], { STUB_BAD_VERSION: "1.3.0" });
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /Going back to the old version/);
    assert.match(r.out, /Back on the old version, and healthy/);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n", "the old version is back");
    assert.equal(ups(t.log()), 2, "restarted on the new version, then on the old one");
    assert.match(fs.readFileSync(path.join(t.dir, "update-log.txt"), "utf-8"), /FAILED and rolled back/);
  });

  it("goes back when docker cannot start the new version", () => {
    const t = setup();
    const r = t.run(["--yes", "1.3.0"], { STUB_UP_FAIL: "1" });
    assert.equal(r.code, 1);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
  });

  it("stops before changing anything when the version cannot be downloaded or the backup fails", () => {
    const a = setup();
    const noPull = a.run(["--yes", "1.3.0"], { STUB_PULL_FAIL: "1" });
    assert.equal(noPull.code, 2);
    assert.match(noPull.out, /not published yet|expired/);
    assert.equal(a.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
    const b = setup();
    const noBackup = b.run(["--yes", "1.3.0"], { STUB_TAR_FAIL: "1" });
    assert.equal(noBackup.code, 2);
    assert.match(noBackup.out, /backup failed/);
    assert.equal(b.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
    assert.equal(ups(b.log()), 0);
  });

  it("'latest' picks the newest release (1.10.0 beats 1.9.0) and ignores release candidates", () => {
    const t = setup();
    const r = t.run(["--dry-run", "latest"]);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Update to:\s+1\.10\.0/);
  });

  it("--check says whether a newer version exists and changes nothing", () => {
    const t = setup();
    const r = t.run(["--check"]);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /You run:\s+1\.2\.0/);
    assert.match(r.out, /Newest:\s+1\.10\.0/);
    assert.match(r.out, /Update with:/);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
  });

  it("asks before changing anything, and refuses without a yes", () => {
    const t = setup();
    const r = t.run(["1.3.0"], {}, "no\n");
    assert.equal(r.code, 2);
    assert.match(r.out, /did not type yes/);
    assert.equal(t.envText(), "WITNESS_VERSION=1.2.0\nSECRET_KEY=keep-me\nOTHER=1\n");
    const yes = setup().run(["1.3.0"], {}, "yes\n");
    assert.equal(yes.code, 0, yes.out);
  });

  it("refuses a version that is not a version number, a missing setting, and an unknown option", () => {
    const t = setup();
    assert.equal(t.run(["--yes", "latest-ish"]).code, 2);
    assert.equal(t.run(["--yes", "1.3"]).code, 2);
    assert.equal(t.run(["--yes", "--bogus", "1.3.0"]).code, 2);
    const noVar = setup("OTHER=1\n");
    const r = noVar.run(["--yes", "1.3.0"]);
    assert.equal(r.code, 2);
    assert.match(r.out, /no line starting WITNESS_VERSION=/);
  });

  it("uses the docker cosign image when the cosign program is not installed or docker mode is asked for", () => {
    const t = setup();
    // Without a cosign program (or when asked to) the script runs cosign in docker; the docker stand-in answers.
    const r = t.run(["--yes", "1.3.0"], { WITNESS_COSIGN_MODE: "docker" });
    assert.equal(r.code, 0, r.out);
    assert.match(t.log(), /docker run --rm --user 0 -v .*config\.json:\/root\/\.docker\/config\.json:ro .*cosign.* verify ghcr\.io\/pegbitstudio\/witness@sha256:/);
  });
});
