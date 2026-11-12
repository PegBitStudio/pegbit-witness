/**
 * People signing in as themselves.
 *
 * Two standard ways, either or both:
 *
 *  - Named accounts: email, password and a six-digit code from an
 *    authenticator app (Google Authenticator, Microsoft Authenticator, 1Password,
 *    Authy: RFC 6238). For organisations without a company login service.
 *  - Company login (single sign-on) over OpenID Connect: Okta, Microsoft Entra
 *    ID, Google Workspace, Ping, OneLogin, JumpCloud, Auth0, Keycloak and others.
 *    The company's own login and MFA apply; groups decide each person's role.
 *
 * Either way every approval, review and policy change is sealed with the
 * person's own email instead of a shared key's name. AI agents keep their keys.
 */

import fs from "node:fs";
import nodeCrypto, { type JsonWebKey } from "node:crypto";
import path from "node:path";

export type PersonRole = "auditor" | "approver" | "operator" | "admin";
/** Workspace id, or "*" for every workspace. */
export type RoleGrants = Readonly<Record<string, PersonRole>>;

// ── Authenticator codes (RFC 6238) ──────────────────────────────────────────

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function newTotpSecret(): string {
  const bytes = nodeCrypto.randomBytes(20);
  let bits = "";
  for (const b of bytes) bits += b.toString(2).padStart(8, "0");
  return bits.match(/.{5}/g)!.map((c) => BASE32[parseInt(c, 2)]).join("");
}

function base32Bytes(secret: string): Buffer {
  const clean = secret.replace(/[\s=]/g, "").toUpperCase();
  let bits = "";
  for (const ch of clean) {
    const v = BASE32.indexOf(ch);
    if (v < 0) throw new Error("Authenticator secret is not valid base32");
    bits += v.toString(2).padStart(5, "0");
  }
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
}

export function totpCode(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = nodeCrypto.createHmac("sha1", base32Bytes(secret)).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0xf;
  const n = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(n).padStart(6, "0");
}

/** The time step a code matches (allowing one step of clock drift either way), or null. */
export function verifyTotp(secret: string, code: string, now = Date.now()): number | null {
  const c = String(code ?? "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return null;
  const step = Math.floor(now / 30_000);
  for (const s of [step, step - 1, step + 1]) {
    const expected = totpCode(secret, s);
    if (nodeCrypto.timingSafeEqual(Buffer.from(expected), Buffer.from(c))) return s;
  }
  return null;
}

export function otpauthUrl(secret: string, email: string, issuer = "PegBit Witness"): string {
  return `otpauth://totp/${encodeURIComponent(`${issuer}:${email}`)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

// ── Passwords ───────────────────────────────────────────────────────────────

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 32 };

export function hashPassword(password: string): string {
  const salt = nodeCrypto.randomBytes(16);
  const hash = nodeCrypto.scryptSync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64")}$${hash.toString("base64")}`;
}

export function checkPassword(password: string, stored: string): boolean {
  const [kind, n, r, p, salt, hash] = stored.split("$");
  if (kind !== "scrypt" || !salt || !hash) return false;
  const expected = Buffer.from(hash, "base64");
  const got = nodeCrypto.scryptSync(String(password ?? ""), Buffer.from(salt, "base64"), expected.length, { N: Number(n), r: Number(r), p: Number(p) });
  return nodeCrypto.timingSafeEqual(got, expected);
}

export function passwordProblem(password: string): string | null {
  if (typeof password !== "string" || password.length < 12) return "Passwords must be at least 12 characters";
  if (password.length > 200) return "Passwords must be at most 200 characters";
  return null;
}

/** A random password that is easy to type once: four groups of five. */
export function generatePassword(): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const pick = () => alphabet[nodeCrypto.randomInt(alphabet.length)];
  return Array.from({ length: 4 }, () => Array.from({ length: 5 }, pick).join("")).join("-");
}

// ── Named accounts ──────────────────────────────────────────────────────────

export interface UserRecord {
  readonly email: string;
  readonly name?: string;
  readonly passwordHash: string;
  /** Set once the person has added Witness to their authenticator app. */
  readonly totpSecret?: string;
  /** The last code's time step, so a code cannot be used twice. */
  readonly totpLastStep?: number;
  readonly roles: RoleGrants;
  readonly disabled?: boolean;
  readonly createdAt: string;
  /** Who invited this person (an email, or "the admin key"). */
  readonly invitedBy?: string;
  /** When they last finished signing in. */
  readonly lastSignInAt?: string;
  /**
   * A one-time link waiting to be used: an invitation (set a first password) or a reset.
   * Only the hash of the token is kept, so the file never holds a usable link.
   */
  readonly invite?: { readonly tokenHash: string; readonly expires: string; readonly kind: "invite" | "reset"; readonly by: string };
}

/** A one-time token for an invitation or reset link, and the hash that is stored. */
export function newLinkToken(): { token: string; tokenHash: string } {
  const token = nodeCrypto.randomBytes(32).toString("base64url");
  return { token, tokenHash: hashLinkToken(token) };
}

export function hashLinkToken(token: string): string {
  return nodeCrypto.createHash("sha256").update(String(token ?? "")).digest("hex");
}

export function emailProblem(email: string): string | null {
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return "That does not look like an email address";
  return null;
}

/**
 * Accounts in one JSON file, re-read on every sign-in so the command line can
 * add or disable people while the server runs. Holds password hashes and
 * authenticator secrets: keep it readable by the Witness service only.
 */
export class UserStore {
  readonly file: string;

  constructor(file: string) {
    this.file = file;
  }

  all(): UserRecord[] {
    if (!fs.existsSync(this.file)) return [];
    const raw = JSON.parse(fs.readFileSync(this.file, "utf-8")) as { users?: UserRecord[] };
    return raw.users ?? [];
  }

  get(email: string): UserRecord | undefined {
    const e = normaliseEmail(email);
    return this.all().find((u) => u.email === e);
  }

  put(user: UserRecord): void {
    const users = this.all().filter((u) => u.email !== user.email);
    users.push(user);
    users.sort((a, b) => a.email.localeCompare(b.email));
    fs.mkdirSync(path.dirname(path.resolve(this.file)), { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ users }, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  /** The account a one-time link belongs to, if the link is still valid. */
  byLinkToken(token: string, now = Date.now()): UserRecord | undefined {
    if (!token) return undefined;
    const want = Buffer.from(hashLinkToken(token));
    return this.all().find((u) => {
      if (!u.invite || u.disabled || Date.parse(u.invite.expires) < now) return false;
      const have = Buffer.from(u.invite.tokenHash);
      return have.length === want.length && nodeCrypto.timingSafeEqual(have, want);
    });
  }

  remove(email: string): boolean {
    const e = normaliseEmail(email);
    const before = this.all();
    if (!before.some((u) => u.email === e)) return false;
    const users = before.filter((u) => u.email !== e);
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ users }, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    return true;
  }
}

export function normaliseEmail(email: string): string {
  return String(email ?? "").trim().toLowerCase();
}

export function validRoles(roles: unknown): string | null {
  if (!roles || typeof roles !== "object" || Array.isArray(roles) || !Object.keys(roles).length) return "Give the person at least one role";
  for (const [ws, role] of Object.entries(roles)) {
    if (!/^(\*|[a-z0-9][a-z0-9_-]{0,63})$/i.test(ws)) return `"${ws}" is not a workspace id`;
    if (!["auditor", "approver", "operator", "admin"].includes(role as string)) return `Role must be auditor, approver, operator or admin (got "${role}")`;
    if (role === "admin" && ws !== "*") return "admin applies to every workspace: use \"*\"";
  }
  return null;
}

// ── Company login: OpenID Connect ───────────────────────────────────────────

export interface OidcConfig {
  /** e.g. https://login.microsoftonline.com/<tenant>/v2.0, https://acme.okta.com, https://accounts.google.com */
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  /** The callback registered with the provider: <console address>/api/sso/callback */
  readonly redirectUri: string;
  /** Shown on the sign-in button, e.g. "Microsoft" or "Okta". */
  readonly label?: string;
  /** Claim holding the person's groups. Default "groups" (Entra: "groups" or "roles"). */
  readonly groupsClaim?: string;
  /** Which group gives which role where. Checked in order; a person gets every role that matches. */
  readonly roleMap: readonly { readonly group: string; readonly role: PersonRole; readonly workspace?: string }[];
  /** Only accept people whose email is in one of these domains. */
  readonly allowedDomains?: readonly string[];
  readonly scopes?: string;
}

interface Discovery { authorization_endpoint: string; token_endpoint: string; jwks_uri: string; issuer: string }

export interface OidcPerson { readonly email: string; readonly name?: string; readonly groups: readonly string[]; readonly roles: RoleGrants }

/** The person's roles from their groups: the highest role per workspace. */
export function rolesFromGroups(groups: readonly string[], map: OidcConfig["roleMap"]): RoleGrants {
  const rank = { auditor: 1, approver: 2, operator: 3, admin: 4 } as const;
  const out: Record<string, PersonRole> = {};
  for (const m of map) {
    if (!groups.includes(m.group)) continue;
    const ws = m.role === "admin" ? "*" : m.workspace ?? "*";
    if (!out[ws] || rank[m.role] > rank[out[ws]]) out[ws] = m.role;
  }
  return out;
}

export class OidcClient {
  private discovery?: { at: number; doc: Discovery };
  private jwks?: { at: number; keys: JsonWebKey[] };
  /** Sign-ins in progress: state → nonce, PKCE verifier, expiry. */
  private readonly pending = new Map<string, { nonce: string; verifier: string; expires: number }>();

  readonly config: OidcConfig;

  constructor(config: OidcConfig) {
    this.config = config;
  }

  private async meta(): Promise<Discovery> {
    if (this.discovery && Date.now() - this.discovery.at < 3_600_000) return this.discovery.doc;
    const url = `${this.config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
    const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`Could not read the login service's settings (${res.status} from ${url})`);
    const doc = (await res.json()) as Discovery;
    if (doc.issuer.replace(/\/$/, "") !== this.config.issuer.replace(/\/$/, "")) throw new Error("The login service names a different issuer than configured");
    this.discovery = { at: Date.now(), doc };
    return doc;
  }

  /** Where to send the browser, and the state to bind to it. */
  async start(): Promise<{ url: string; state: string }> {
    const doc = await this.meta();
    const now = Date.now();
    for (const [k, v] of this.pending) if (v.expires < now) this.pending.delete(k);
    if (this.pending.size > 10_000) this.pending.clear();
    const state = nodeCrypto.randomBytes(24).toString("base64url");
    const nonce = nodeCrypto.randomBytes(24).toString("base64url");
    const verifier = nodeCrypto.randomBytes(32).toString("base64url");
    const challenge = nodeCrypto.createHash("sha256").update(verifier).digest("base64url");
    this.pending.set(state, { nonce, verifier, expires: now + 10 * 60_000 });
    const q = new URLSearchParams({
      response_type: "code",
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      scope: this.config.scopes ?? "openid email profile",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    return { url: `${doc.authorization_endpoint}?${q}`, state };
  }

  /** Finish a sign-in: exchange the code, verify the ID token, read the person. */
  async finish(code: string, state: string): Promise<OidcPerson> {
    const p = this.pending.get(state);
    this.pending.delete(state);
    if (!p || p.expires < Date.now()) throw new Error("This sign-in has expired or was already used. Start again.");
    const doc = await this.meta();
    const res = await fetch(doc.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: `Basic ${Buffer.from(`${encodeURIComponent(this.config.clientId)}:${encodeURIComponent(this.config.clientSecret)}`).toString("base64")}` },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: this.config.redirectUri, code_verifier: p.verifier }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`The login service refused the sign-in (${res.status})`);
    const tokens = (await res.json()) as { id_token?: string };
    if (!tokens.id_token) throw new Error("The login service returned no ID token");
    const claims = await this.verifyIdToken(tokens.id_token, doc, p.nonce);

    const email = normaliseEmail(String(claims.email ?? claims.preferred_username ?? claims.upn ?? ""));
    if (!email.includes("@")) throw new Error("The login service did not say who you are (no email). Ask IT to include the email claim.");
    if (claims.email_verified === false) throw new Error("Your email address is not verified with the login service");
    const domains = this.config.allowedDomains ?? [];
    if (domains.length && !domains.some((d) => email.endsWith(`@${d.toLowerCase()}`))) throw new Error(`${email} is not in an allowed domain`);
    const raw = claims[this.config.groupsClaim ?? "groups"];
    const groups = Array.isArray(raw) ? raw.map(String) : typeof raw === "string" ? [raw] : [];
    return { email, ...(typeof claims.name === "string" ? { name: claims.name } : {}), groups, roles: rolesFromGroups(groups, this.config.roleMap) };
  }

  private async keys(force: boolean, doc: Discovery): Promise<JsonWebKey[]> {
    if (!force && this.jwks && Date.now() - this.jwks.at < 3_600_000) return this.jwks.keys;
    const res = await fetch(doc.jwks_uri, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`Could not read the login service's signing keys (${res.status})`);
    const keys = ((await res.json()) as { keys: JsonWebKey[] }).keys ?? [];
    this.jwks = { at: Date.now(), keys };
    return keys;
  }

  private async verifyIdToken(token: string, doc: Discovery, nonce: string): Promise<Record<string, unknown>> {
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("The ID token is malformed");
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf-8")) as { alg?: string; kid?: string };
    const algs: Record<string, string> = { RS256: "RSA-SHA256", RS384: "RSA-SHA384", RS512: "RSA-SHA512", ES256: "SHA256", ES384: "SHA384", PS256: "RSA-SHA256" };
    if (!header.alg || !algs[header.alg]) throw new Error(`The ID token uses an unsupported signature (${header.alg ?? "none"})`);
    const find = (keys: JsonWebKey[]) => keys.find((k) => (k as { kid?: string }).kid === header.kid) ?? (keys.length === 1 && !header.kid ? keys[0] : undefined);
    let jwk = find(await this.keys(false, doc));
    if (!jwk) jwk = find(await this.keys(true, doc)); // The provider may have rotated its keys.
    if (!jwk) throw new Error("The ID token is signed with a key the login service does not publish");
    const key = nodeCrypto.createPublicKey({ key: jwk, format: "jwk" });
    const data = Buffer.from(`${parts[0]}.${parts[1]}`);
    const sig = Buffer.from(parts[2]!, "base64url");
    const ok = header.alg.startsWith("ES")
      ? nodeCrypto.verify(algs[header.alg]!, data, { key, dsaEncoding: "ieee-p1363" }, sig)
      : header.alg.startsWith("PS")
        ? nodeCrypto.verify(algs[header.alg]!, data, { key, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig)
        : nodeCrypto.verify(algs[header.alg]!, data, key, sig);
    if (!ok) throw new Error("The ID token's signature does not match");
    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf-8")) as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (String(claims.iss).replace(/\/$/, "") !== doc.issuer.replace(/\/$/, "")) throw new Error("The ID token is from a different issuer");
    if (!aud.includes(this.config.clientId)) throw new Error("The ID token was issued for a different application");
    if (typeof claims.exp !== "number" || claims.exp < now - 60) throw new Error("The ID token has expired");
    if (typeof claims.iat === "number" && claims.iat > now + 300) throw new Error("The ID token is dated in the future");
    if (claims.nonce !== nonce) throw new Error("The ID token does not belong to this sign-in");
    return claims;
  }
}
