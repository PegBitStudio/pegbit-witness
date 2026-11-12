// The QR code the console draws for authenticator setup (console/qr.js).
// The encoder was checked once against an independent decoder (jsQR): every length from 1 to 176 bytes,
// versions 1 to 9, plus real setup addresses. These tests keep it from changing by accident.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const source = fs.readFileSync(path.resolve(import.meta.dirname, "../console/qr.js"), "utf-8");
const sandbox: Record<string, unknown> = { TextEncoder };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(source, sandbox);
const QR = sandbox.WitnessQR as { matrix(text: string): { size: number; version: number; dark(x: number, y: number): boolean } };

const grid = (text: string) => {
  const m = QR.matrix(text);
  let s = "";
  for (let y = 0; y < m.size; y++) { for (let x = 0; x < m.size; x++) s += m.dark(x, y) ? "1" : "0"; s += "\n"; }
  return { m, s, hash: crypto.createHash("sha256").update(s).digest("hex") };
};
const secret = "QEXH7YNGPNVPNNTOKNORH2JVPMPMKPRN";
const setupUrl = `otpauth://totp/PegBit%20Witness:ada%40example.org?secret=${secret}&issuer=PegBit%20Witness`;

describe("QR code for the authenticator app", () => {
  it("picks the smallest version that fits", () => {
    assert.equal(QR.matrix("A").version, 1);
    assert.equal(QR.matrix("x".repeat(14)).version, 1);
    assert.equal(QR.matrix("x".repeat(15)).version, 2);
    assert.equal(QR.matrix(setupUrl).version, 7);
    assert.equal(QR.matrix("x".repeat(180)).version, 9);
    assert.equal(QR.matrix("x".repeat(180)).size, 53);
  });

  it("refuses text that does not fit instead of drawing a broken code", () => {
    assert.throws(() => QR.matrix("x".repeat(181)), /too long/);
  });

  it("has the three corner squares, the timing lines and the dark module", () => {
    const { m } = grid(setupUrl);
    const corner = (cx: number, cy: number) => {
      for (let dy = -3; dy <= 3; dy++) for (let dx = -3; dx <= 3; dx++) {
        const ring = Math.max(Math.abs(dx), Math.abs(dy));
        assert.equal(m.dark(cx + dx, cy + dy), ring !== 2, `corner ${cx},${cy} at ${dx},${dy}`);
      }
    };
    corner(3, 3); corner(m.size - 4, 3); corner(3, m.size - 4);
    for (let i = 8; i < m.size - 8; i++) { assert.equal(m.dark(6, i), i % 2 === 0); assert.equal(m.dark(i, 6), i % 2 === 0); }
    assert.equal(m.dark(8, m.size - 8), true);
  });

  it("gives the same picture for the same text, and different text a different picture", () => {
    assert.equal(grid(setupUrl).hash, grid(setupUrl).hash);
    assert.notEqual(grid(setupUrl).hash, grid(setupUrl.replace("ada", "bob")).hash);
  });

  it("matches the pictures an independent decoder read back correctly", () => {
    assert.equal(grid("A").hash, "a3196dc801b55f45c46ca02b41e3fd1b15b259c324ac3b6b4dfab5b3fe4937ef");
    assert.equal(grid(setupUrl).hash, "9ebb37973490465fb1a9c8beb101f05bac19eb1d3db754d848351b3927eb7d58");
    assert.equal(grid("x".repeat(180)).hash, "39f785ce69c18194ef8192f8ab7f61f5b6f07bbf9be18ed03c672af01d76ded7");
  });

  it("the console loads it before it draws the sign-in pages", () => {
    const html = fs.readFileSync(path.resolve(import.meta.dirname, "../console/index.html"), "utf-8");
    assert.ok(html.indexOf('src="qr.js"') > 0 && html.indexOf('src="qr.js"') < html.indexOf('src="console.js"'));
  });
});
