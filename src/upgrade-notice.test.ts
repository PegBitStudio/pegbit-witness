// The change notice: tells the app owners what changes, and never prints a key.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { buildNotice } from "./upgrade-notice.ts";
import { buildDeployment } from "./init.ts";

const cfg = (name: string, over: (w: Record<string, any>) => void = () => undefined) => {
  const w = JSON.parse(buildDeployment({ name, version: "1.0.0" }).files["workspaces.live.json"]!);
  over(w.workspaces[0]);
  return w;
};

describe("upgrade notice", () => {
  it("says nothing changes when nothing does", () => {
    const n = buildNotice({ oldConfig: cfg("acme"), newConfig: cfg("acme") });
    assert.equal(n.changes.length, 0);
    assert.match(n.text, /Nothing that the apps can see changes/);
  });

  it("lists address, port, key-holding and workspace changes in plain words", () => {
    const n = buildNotice({
      oldConfig: cfg("acme"), newConfig: cfg("acme", (w) => { w.proxy.port = 9000; delete w.proxy.upstreamKeyEnv; }),
      oldAddress: "https://a.example.org:8443", newAddress: "https://b.example.org:8443",
    });
    const text = n.text;
    assert.match(text, /gateway address changes from https:\/\/a\.example\.org:8443 to https:\/\/b\.example\.org:8443/);
    assert.match(text, /gateway port changes from 8081 to 9000/);
    assert.match(text, /no longer holds the AI provider key/);
    assert.match(text, /fall back to calling the AI directly/);
  });

  it("notices a changed key value without printing either value", () => {
    const secretOld = "old-secret-value-1234567890abcdef", secretNew = "new-secret-value-1234567890abcdef";
    const n = buildNotice({
      oldConfig: cfg("acme"), newConfig: cfg("acme"),
      oldEnv: { ACME_LIVE_AGENT_KEY: secretOld }, newEnv: { ACME_LIVE_AGENT_KEY: secretNew },
    });
    assert.equal(n.changes.length, 1);
    assert.match(n.text, /value of the agent key "acme-agents" changes/);
    assert.ok(!n.text.includes(secretOld) && !n.text.includes(secretNew));
  });

  it("flags removed and added workspaces", () => {
    const n = buildNotice({ oldConfig: cfg("acme"), newConfig: cfg("other") });
    assert.match(n.text, /"acme" no longer exists/);
    assert.match(n.text, /new workspace "other"/);
  });
});
