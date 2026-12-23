/**
 * Personal data: spotting it in what agents send and read, and fingerprinting
 * it so the evidence can answer "which AI actions touched this person's data?"
 * without ever storing the data itself.
 *
 * WHAT THIS DOES NOT CLAIM
 *
 * Patterns find structured personal data: email addresses, phone numbers,
 * payment card numbers, national ID numbers and bank account numbers. They do
 * not recognise names, street addresses or free-text descriptions of a person.
 * Places and tools that hold personal data are therefore declared in the
 * policy (`personalData` on a tool, `personalDataLocations`), so access to
 * them is checked whatever the content looks like.
 */

import nodeCrypto from "node:crypto";

export type PersonalDataKind = "email" | "phone" | "card" | "national_id" | "bank_account";

export interface PersonalDataMatch {
  readonly kind: PersonalDataKind;
  readonly value: string;
}

const PATTERNS: readonly { kind: PersonalDataKind; re: RegExp; valid?: (v: string) => boolean }[] = [
  { kind: "email", re: /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi },
  { kind: "card", re: /\b(?:\d[ -]?){12,18}\d\b/g, valid: (v) => luhn(v.replace(/\D/g, "")) },
  // US social security number, UK national insurance number.
  { kind: "national_id", re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b|\b[A-CEGHJ-PR-TW-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b/g },
  { kind: "bank_account", re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, valid: ibanValid },
  // International (+44 20 7946 0958) or grouped national numbers ((212) 555-0182, 020 7946 0958, 0803 123 4567).
  { kind: "phone", re: /(?<![\w+])(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])\d{3,4}[ .-]?\d{3,4}(?!\w)/g, valid: (v) => { const d = v.replace(/\D/g, "").length; return d >= 9 && d <= 15; } },
];

/** Structured personal data in text, each distinct value once. Cards are matched before phones so a card is not counted twice. */
export function findPersonalData(text: string): PersonalDataMatch[] {
  const out: PersonalDataMatch[] = [];
  const seen = new Set<string>();
  let rest = text;
  for (const p of PATTERNS) {
    for (const m of rest.matchAll(p.re)) {
      const value = m[0].trim();
      if (p.valid && !p.valid(value)) continue;
      const key = `${p.kind}:${normalise(value)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: p.kind, value });
    }
    // Blank out what matched so a later, looser pattern does not match it again.
    rest = rest.replace(p.re, (v) => (p.valid && !p.valid(v) ? v : " ".repeat(v.length)));
  }
  return out;
}

/**
 * A one-way fingerprint of a personal value, scoped to the tenant. The same
 * person gives the same fingerprint every time, so their data can be traced
 * through the evidence; the value itself is never stored.
 */
export function personalFingerprint(tenantId: string, value: string): string {
  return nodeCrypto.createHash("sha256").update(`witness-personal-data\u0000${tenantId}\u0000${normalise(value)}`).digest("hex");
}

function normalise(value: string): string {
  const v = value.trim().toLowerCase();
  // Phone, card and account numbers are the same however they are spaced or punctuated.
  return /[a-z@]/.test(v.replace(/^[a-z]{2}\d{2}/, "")) ? v : v.replace(/[^a-z0-9+]/g, "");
}

function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

function ibanValid(raw: string): boolean {
  const v = raw.replace(/ /g, "");
  if (v.length < 15 || v.length > 34) return false;
  const moved = (v.slice(4) + v.slice(0, 4)).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55));
  let rem = 0;
  for (const ch of moved) rem = (rem * 10 + Number(ch)) % 97;
  return rem === 1;
}
