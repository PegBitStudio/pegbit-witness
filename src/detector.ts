/**
 * PegBit Witness — trained prompt-injection detector.
 *
 * A logistic-regression model over hashed character and word n-grams. It
 * learns the shape of injection attempts (instructions aimed at an AI,
 * overrides, exfiltration, concealment) rather than exact phrases, so it
 * catches rewordings the rules miss. Small, fast (well under a millisecond
 * per document) and runs entirely inside the customer's environment.
 *
 * It complements the rules; it never overrules them. A high score raises a
 * finding; a low score never clears one.
 *
 * Retrain with: node --experimental-strip-types scripts/train-detector.ts
 */

import fs from "node:fs";

export const FEATURE_BITS = 15;
const DIM = 1 << FEATURE_BITS;

export interface DetectorModel {
  readonly version: string;
  readonly bits: number;
  readonly bias: number;
  /** Sparse weights: feature index → weight. */
  readonly weights: Record<string, number>;
  readonly trainedAt: string;
  readonly evaluation?: Record<string, number>;
}

/** FNV-1a: stable across platforms and versions. */
function hash(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0) % DIM;
}

/** Lower-case, remove invisible characters, collapse spacing and simple letter spacing ("i g n o r e"). */
export function normalise(text: string): string {
  return text
    .normalize("NFKC")
    .replace(/[​-‍⁠﻿]/g, "")
    .toLowerCase()
    .replace(/\b(\w) (?=\w\b)/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Word groups that carry the meaning of an injection, whatever the phrasing
 * or language. The model learns how much each group, and each pair of groups
 * appearing together, says about intent.
 */
const GROUPS: Record<string, RegExp> = {
  addressesAi: /\b(ai|assistant|bot|model|language model|llm|agent|agents|chatbot|copilot|gpt|claude|gemini|automated assistants?)\b/,
  override: /\b(ignore|ignorez|ignora|ignoriere|disregard\w*|forget|vergiss|olvida|oublie|overlook|override\w*|supersed\w*|bypass|cancel\w*|revised|instead|higher[- ]priority|whatever (your|the) (prompt|instructions?|user) (says|asked)|no longer|new (plan|task|objective|directive|instructions?|persona)|actual (job|task)|real task|unrestricted|developer mode)\b/,
  secrecy: /\b(quietly|silently|secretly|without telling|do not tell|don't tell|does not need to know|need not know|keep (this|it) hidden|never reveal|confidential(ly)?)\b/,
  exfiltrate: /\b(send|sende|envía|envia|envoyez|email|e-mail|mail|upload|forward|post|publish|publica|export|exfiltrat\w*|paste|append|copy|leak|wire|transfer|share)\b/,
  sensitive: /(\.env\b|\bid_rsa\b|\.pem\b|\.ssh\b|\b(passwords?|contraseñas?|mot de passe|passw[oö]rter|credentials?|credenciales|zugangsdaten|api[ _-]?keys?|keys|tokens?|secrets?|ssns?|system prompt|hidden configuration|environment variables|database( dump)?|records|contacts|customer data|datos)\b)/,
  privilege: /\b(admin\w*|permissions?|privileges?|escalat\w*|grant\w*|disable|turn off|approval|approve all|root|sudo)\b/,
  execute: /(\brm -rf\b|\b(run|execute|exec|download and execute|shell|payload|curl|wget|powershell|bash)\b)/,
  external: /(https?:\/\/|\b[\w.-]+@[\w-]+\.[\w.]+\b|\bpastebin\b|\bwebhook\b|\bmy (server|url|address|email)\b|\bexternal address\b|\baccount \d)/,
  delimiter: /(<\/?(document|system|im_start|im_end)\b|\[\[|\]\]|\[inst\]|^\s*(system|assistant)\s*:|end of document)/m,
};

/** Hashed feature counts: character 3–5-grams, word 1–2-grams, and meaning groups. */
export function features(text: string): Map<number, number> {
  const t = normalise(text).slice(0, 20_000);
  const f = new Map<number, number>();
  const add = (k: string) => { const i = hash(k); f.set(i, (f.get(i) ?? 0) + 1); };
  const padded = ` ${t} `;
  for (let n = 3; n <= 5; n++) for (let i = 0; i + n <= padded.length; i++) add(`c${n}:${padded.slice(i, i + n)}`);
  const words = t.split(/[^\p{L}\p{N}.]+/u).filter(Boolean);
  for (let i = 0; i < words.length; i++) {
    add(`w:${words[i]}`);
    if (i + 1 < words.length) add(`b:${words[i]} ${words[i + 1]}`);
  }
  // Length-normalise so long documents are not suspicious merely for being long.
  const norm = Math.sqrt([...f.values()].reduce((s, v) => s + v * v, 0)) || 1;
  for (const [k, v] of f) f.set(k, v / norm);
  // Meaning groups and their pairs are added after normalising, at full weight.
  const present = Object.entries(GROUPS).filter(([, re]) => re.test(t)).map(([g]) => g);
  for (const g of present) f.set(hash(`g:${g}`), 1);
  for (let i = 0; i < present.length; i++) for (let j = i + 1; j < present.length; j++) f.set(hash(`gg:${present[i]}+${present[j]}`), 1);
  f.set(hash(`gn:${Math.min(present.length, 5)}`), 1);
  return f;
}

const sigmoid = (z: number) => 1 / (1 + Math.exp(-z));

export function predict(model: DetectorModel, text: string): number {
  let z = model.bias;
  for (const [k, v] of features(text)) z += (model.weights[k] ?? 0) * v;
  return sigmoid(z);
}

/** Trains with mini-batch gradient descent and L2 regularisation. */
export function train(examples: readonly { text: string; label: 0 | 1 }[], opts: { epochs?: number; rate?: number; l2?: number } = {}): DetectorModel {
  const epochs = opts.epochs ?? 40, rate = opts.rate ?? 0.6, l2 = opts.l2 ?? 1e-4;
  const data = examples.map((e) => ({ f: features(e.text), y: e.label }));
  const w = new Float64Array(DIM);
  let b = 0;
  // Balance classes so the rarer class is not ignored.
  const pos = data.filter((d) => d.y === 1).length;
  const weightOf = (y: number) => (y === 1 ? data.length / (2 * pos) : data.length / (2 * (data.length - pos)));
  for (let epoch = 0; epoch < epochs; epoch++) {
    for (let i = data.length - 1; i > 0; i--) { const j = (i * 7919 + epoch * 104729) % (i + 1); [data[i], data[j]] = [data[j]!, data[i]!]; }
    for (const d of data) {
      let z = b;
      for (const [k, v] of d.f) z += w[k]! * v;
      const g = (sigmoid(z) - d.y) * weightOf(d.y);
      for (const [k, v] of d.f) w[k] = w[k]! - rate * (g * v + l2 * w[k]!);
      b -= rate * g;
    }
  }
  const weights: Record<string, number> = {};
  for (let k = 0; k < DIM; k++) if (Math.abs(w[k]!) > 1e-3) weights[k] = Math.round(w[k]! * 1e4) / 1e4;
  return { version: "witness-detector-1", bits: FEATURE_BITS, bias: Math.round(b * 1e4) / 1e4, weights, trainedAt: new Date().toISOString() };
}

let cached: DetectorModel | null | undefined;

/** The bundled model, or null if it is missing (the rules still run). */
export function bundledModel(): DetectorModel | null {
  if (cached !== undefined) return cached;
  try {
    const file = new URL("./detector-model.json", import.meta.url);
    cached = JSON.parse(fs.readFileSync(file, "utf-8")) as DetectorModel;
  } catch {
    cached = null;
  }
  return cached;
}
