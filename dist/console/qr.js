/**
 * A small QR code encoder for the console, so setting up an authenticator app can be done by scanning.
 * No dependencies and no network: the console's security policy allows only its own scripts.
 *
 * Byte mode, error correction level M, versions 1 to 9 (up to 180 bytes). Based on the public QR Code
 * specification (ISO/IEC 18004); the structure follows the well-known compact reference implementations.
 *
 *   WitnessQR.matrix("text")  ->  { size, dark(x, y) }
 *   WitnessQR.svg("text")     ->  an <svg> element (browser only)
 */
"use strict";

(function (root) {
  const ECC_PER_BLOCK = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22]; // level M, versions 1..9
  const BLOCKS = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5];
  const MAX_VERSION = 9;

  // ── Reed-Solomon over GF(256) ────────────────────────────────────────────
  function gfMul(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((y >>> i) & 1) * x;
    }
    return z;
  }
  function rsDivisor(degree) {
    const result = new Array(degree).fill(0);
    result[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) {
        result[j] = gfMul(result[j], root);
        if (j + 1 < degree) result[j] ^= result[j + 1];
      }
      root = gfMul(root, 0x02);
    }
    return result;
  }
  function rsRemainder(data, divisor) {
    const result = divisor.map(() => 0);
    for (const b of data) {
      const factor = b ^ result.shift();
      result.push(0);
      divisor.forEach((coef, i) => { result[i] ^= gfMul(coef, factor); });
    }
    return result;
  }

  // ── Sizes ────────────────────────────────────────────────────────────────
  function rawModules(ver) {
    let result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      const n = Math.floor(ver / 7) + 2;
      result -= (25 * n - 10) * n - 55;
      if (ver >= 7) result -= 36;
    }
    return result;
  }
  const dataCodewords = (ver) => Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ver] * BLOCKS[ver];
  function alignPositions(ver) {
    if (ver === 1) return [];
    const n = Math.floor(ver / 7) + 2;
    const size = ver * 4 + 17;
    const step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
    const result = [6];
    for (let pos = size - 7; result.length < n; pos -= step) result.splice(1, 0, pos);
    return result;
  }

  function utf8(text) {
    return Array.from(new TextEncoder().encode(text));
  }

  // ── Building the code ────────────────────────────────────────────────────
  function encode(text) {
    const bytes = utf8(String(text));
    let ver = 1;
    while (ver <= MAX_VERSION && bytes.length > dataCodewords(ver) - 2) ver++;
    if (ver > MAX_VERSION) throw new Error("That text is too long for this QR code");

    // Data bits: mode 0100, 8-bit length, the bytes, a terminator, padding.
    const bits = [];
    const put = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    put(0x4, 4);
    put(bytes.length, 8);
    bytes.forEach((b) => put(b, 8));
    const capacityBits = dataCodewords(ver) * 8;
    put(0, Math.min(4, capacityBits - bits.length));
    put(0, (8 - (bits.length % 8)) % 8);
    for (let pad = 0xec; bits.length < capacityBits; pad ^= 0xec ^ 0x11) put(pad, 8);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));

    // Error correction, then interleave the blocks.
    const numBlocks = BLOCKS[ver];
    const eccLen = ECC_PER_BLOCK[ver];
    const raw = Math.floor(rawModules(ver) / 8);
    const shortBlocks = numBlocks - (raw % numBlocks);
    const shortLen = Math.floor(raw / numBlocks);
    const divisor = rsDivisor(eccLen);
    const blocks = [];
    for (let i = 0, k = 0; i < numBlocks; i++) {
      const dat = data.slice(k, k + shortLen - eccLen + (i < shortBlocks ? 0 : 1));
      k += dat.length;
      const ecc = rsRemainder(dat, divisor);
      if (i < shortBlocks) dat.push(0);
      blocks.push(dat.concat(ecc));
    }
    const all = [];
    for (let i = 0; i < blocks[0].length; i++) {
      blocks.forEach((block, j) => { if (i !== shortLen - eccLen || j >= shortBlocks) all.push(block[i]); });
    }
    return { ver, all };
  }

  function build(text) {
    const { ver, all } = encode(text);
    const size = ver * 4 + 17;
    const modules = Array.from({ length: size }, () => new Array(size).fill(false));
    const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
    const set = (x, y, dark) => { modules[y][x] = dark; fixed[y][x] = true; };
    const bit = (v, i) => ((v >>> i) & 1) !== 0;

    // Function patterns.
    for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
      for (let dy = -4; dy <= 4; dy++) {
        for (let dx = -4; dx <= 4; dx++) {
          const dist = Math.max(Math.abs(dx), Math.abs(dy));
          const x = cx + dx; const y = cy + dy;
          if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, dist !== 2 && dist !== 4);
        }
      }
    }
    const pos = alignPositions(ver);
    pos.forEach((px, i) => pos.forEach((py, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === pos.length - 1) || (i === pos.length - 1 && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(px + dx, py + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
    const formatBits = (mask) => {
      const data = (0 << 3) | mask; // error correction level M is 0
      let rem = data;
      for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      return ((data << 10) | rem) ^ 0x5412;
    };
    const drawFormat = (mask) => {
      const bits = formatBits(mask);
      for (let i = 0; i <= 5; i++) set(8, i, bit(bits, i));
      set(8, 7, bit(bits, 6)); set(8, 8, bit(bits, 7)); set(7, 8, bit(bits, 8));
      for (let i = 9; i < 15; i++) set(14 - i, 8, bit(bits, i));
      for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(bits, i));
      for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(bits, i));
      set(8, size - 8, true);
    };
    drawFormat(0);
    if (ver >= 7) {
      let rem = ver;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const bits = (ver << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const a = size - 11 + (i % 3); const b = Math.floor(i / 3);
        set(a, b, bit(bits, i)); set(b, a, bit(bits, i));
      }
    }

    // Data, in the zigzag order.
    let k = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
          if (!fixed[y][x] && k < all.length * 8) { modules[y][x] = bit(all[k >>> 3], 7 - (k & 7)); k++; }
        }
      }
    }

    // Pick the mask with the lowest penalty. Any mask decodes; this only makes it easier to scan.
    const apply = (mask) => {
      for (let y = 0; y < size; y++) {
        for (let x = 0; x < size; x++) {
          const invert = [(x + y) % 2 === 0, y % 2 === 0, x % 3 === 0, (x + y) % 3 === 0,
            (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, ((x * y) % 2) + ((x * y) % 3) === 0,
            (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (((x + y) % 2) + ((x * y) % 3)) % 2 === 0][mask];
          if (!fixed[y][x] && invert) modules[y][x] = !modules[y][x];
        }
      }
    };
    const penalty = () => {
      let score = 0;
      const lines = [];
      for (let y = 0; y < size; y++) lines.push(modules[y].map((d) => (d ? "1" : "0")).join(""));
      for (let x = 0; x < size; x++) lines.push(modules.map((row) => (row[x] ? "1" : "0")).join(""));
      for (const line of lines) {
        for (const run of line.match(/0+|1+/g)) if (run.length >= 5) score += 3 + (run.length - 5);
        score += 40 * ((line.match(/(?=00001011101)/g) || []).length + (line.match(/(?=10111010000)/g) || []).length);
      }
      for (let y = 0; y < size - 1; y++) for (let x = 0; x < size - 1; x++) {
        const c = modules[y][x];
        if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) score += 3;
      }
      const dark = modules.reduce((n, row) => n + row.filter(Boolean).length, 0);
      return score + (Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1) * 10;
    };
    let best = 0; let bestScore = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      apply(mask); drawFormat(mask);
      const s = penalty();
      if (s < bestScore) { best = mask; bestScore = s; }
      apply(mask); // undo
    }
    apply(best); drawFormat(best);
    return { size, version: ver, dark: (x, y) => x >= 0 && y >= 0 && x < size && y < size && modules[y][x] };
  }

  /** An SVG with a white margin (a QR code needs light around it, whatever the page theme). */
  function svg(text, pixels) {
    const m = build(text);
    const quiet = 4;
    const total = m.size + quiet * 2;
    const NS = "http://www.w3.org/2000/svg";
    const el = document.createElementNS(NS, "svg");
    el.setAttribute("viewBox", `0 0 ${total} ${total}`);
    el.setAttribute("width", String(pixels || 200));
    el.setAttribute("height", String(pixels || 200));
    el.setAttribute("role", "img");
    el.setAttribute("aria-label", "QR code to scan with your authenticator app");
    el.setAttribute("shape-rendering", "crispEdges");
    const bg = document.createElementNS(NS, "rect");
    bg.setAttribute("width", String(total)); bg.setAttribute("height", String(total)); bg.setAttribute("fill", "#ffffff");
    el.append(bg);
    let d = "";
    for (let y = 0; y < m.size; y++) for (let x = 0; x < m.size; x++) if (m.dark(x, y)) d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
    const path = document.createElementNS(NS, "path");
    path.setAttribute("d", d); path.setAttribute("fill", "#000000");
    el.append(path);
    return el;
  }

  root.WitnessQR = { matrix: build, svg };
  if (typeof module !== "undefined" && module.exports) module.exports = root.WitnessQR;
})(typeof window !== "undefined" ? window : globalThis);
