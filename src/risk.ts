/**
 * Reading what an action would really do, however it is written: commands with
 * disguised names, scrambled commands, mass deletion, uploads, programs fetched
 * and run, and private text leaving inside a web address.
 *
 * WHAT THIS DOES NOT CLAIM
 *
 * A shell can express the same thing in endless ways, and no list of patterns
 * covers them all. This raises the cost of hiding and catches the common
 * tricks. Keeping agents away from what they must not touch (docs/SEPARATION.md)
 * is still the real protection.
 */

export interface Risk {
  readonly rule: string;
  readonly severity: "medium" | "high";
  readonly description: string;
}

const PRINTABLE = /^[\x09\x0a\x0d\x20-\x7e]+$/;

function decodeBase64(token: string): string | null {
  if (token.length < 12 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(token)) return null;
  const text = Buffer.from(token.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf-8");
  return text.length >= 6 && PRINTABLE.test(text) ? text : null;
}

/**
 * A command as written, plus how a shell would read it: quotes and escapes
 * inside words removed, simple variables filled in, base64 and hex text
 * decoded. Each reading is on its own line, so the checks see all of them.
 */
export function readCommand(command: string): string {
  // A backslash at the end of a line continues the same command.
  const readings = [command.replace(/\\\r?\n/g, " ")];
  const add = (t: string) => { if (t && !readings.includes(t) && readings.length < 12) readings.push(t); };
  const vars = new Map<string, string>();
  for (const m of command.matchAll(/(?:^|[\s;&|(])([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s;&|]*)/g)) vars.set(m[1]!, m[2]!.replace(/^["']|["']$/g, ""));
  const plain = (t: string) => t
    .replace(/\$\{IFS\}|\$IFS\b/g, " ")
    .replace(/\$\{?([A-Za-z_]\w*)\}?/g, (whole, name: string) => vars.get(name) ?? whole)
    .replace(/(["'])((?:(?!\1).)*)\1/g, "$2")
    .replace(/\\(?=[\w.*/-])(?![nrt]\b)/g, "");
  // Windows paths use backslashes as separators, so only shell-looking commands are unescaped.
  if (!/[a-z]:\\|\\\\|\.\\|\w\\\w+\\/i.test(command)) add(plain(command));
  for (let i = 0; i < readings.length && i < 6; i++) {
    for (const token of readings[i]!.split(/[\s"'`;|&<>()=,]+/)) {
      const text = decodeBase64(token);
      if (text) add(text);
    }
    const hex = readings[i]!.replace(/\\x([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    if (hex !== readings[i]) add(hex);
  }
  // The command as written is never cut short: names are looked for in all of it.
  return [command, readings.filter((r) => r !== command).join("\n").slice(0, 200_000)].filter(Boolean).join("\n");
}

/** The words of a command that could be file names. */
const words = (command: string) => command.split(/[\s"'`;|&<>()=,]+/).filter(Boolean);

/** Turns one shell wildcard word segment into a pattern, or null when it says too little to judge. */
function wildcard(segment: string): RegExp | null {
  if (segment.length > 200 || !/[*?[{]/.test(segment)) return null;
  const literal = segment.replace(/\[[^\]]*\]|\{[^}]*\}|[*?]/g, "");
  if (literal.length < 2 || (literal.length < 3 && !literal.startsWith("."))) return null;
  const body = segment.replace(/\[[^\]]*\]|\{[^}]*\}|[*?]|[^*?[{]+|[[{]/g, (p) => {
    if (p === "*") return ".*";
    if (p === "?") return ".";
    if (/^\[.*\]$/.test(p)) return ".";
    if (/^\{.*\}$/.test(p)) return `(?:${p.slice(1, -1).split(",").map(escape).join("|")})`;
    return escape(p);
  });
  try { return new RegExp(`^${body}$`, "i"); } catch { return null; }
}
const escape = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** True when a word using wildcards could reach this name, e.g. ".wit*" reaches ".witness". */
export function wildcardReaches(command: string, name: string): boolean {
  if (!/[*?[{]/.test(command)) return false;
  const parts = name.replace(/\\/g, "/").split("/").filter(Boolean);
  if (!parts.length) return false;
  for (const word of words(command.replace(/\\/g, "/"))) {
    const segments = word.split("/").filter((s) => s && s !== ".");
    // Every named part of the target must be reached in order, at least one of them through a wildcard.
    for (let i = 0; i + parts.length <= segments.length; i++) {
      let used = false;
      if (parts.every((p, j) => {
        const s = segments[i + j]!;
        if (s.toLowerCase() === p.toLowerCase()) return true;
        const hit = wildcard(s)?.test(p) ?? false;
        used ||= hit;
        return hit;
      }) && used) return true;
    }
  }
  return false;
}

const SECRET_NAMES = [".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json", ".npmrc", ".pgpass", "kubeconfig", "server.pem", "server.key", "secrets.json", "secrets.yaml"];

/** The credential file a command names, plainly or through a wildcard. */
export function secretFileIn(command: string, isSecret: (p: string) => boolean): string | undefined {
  const inspected = command
    // Loading a file into a program, or listing it as ignored, does not show it to the agent.
    .replace(/--env-file(?:-if-exists)?[=\s]+\S+/g, " ")
    .replace(/\becho\s+["']?\.env\S*\s*>>\s*\S*\.gitignore/g, " ");
  for (const w of words(inspected)) {
    if (/\.(example|sample|template|dist)$/i.test(w) || /:\/\//.test(w)) continue;
    const file = w.replace(/^@/, "");
    if (isSecret(file)) return file;
    const last = file.replace(/\\/g, "/").split("/").pop()!;
    if (/^\*\.(pem|key)$/i.test(last)) return file;
    if (wildcard(last) && SECRET_NAMES.some((n) => wildcard(last)!.test(n)) && !/^\*/.test(last)) return file;
  }
  return undefined;
}

const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal)$/i;
const DISPOSABLE = /^(\.\/)?([\w.-]+\/)*(node_modules|dist|build|out|coverage|target|\.next|\.cache|\.turbo|__pycache__|\.pytest_cache|\.venv|venv|tmp|temp)\/?\*?$|^\/tmp\/\S+$/i;
const FETCH = String.raw`(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod|fetch)`;
const SHELL = String.raw`(?:sh|bash|zsh|dash|ash|python3?|node|perl|ruby|php|pwsh|powershell|iex|invoke-expression)`;

/** What a command would do that a person would want to know about first. `approved` says whether a host is on the agent's list. */
export function commandRisks(command: string, approved: (host: string) => boolean): Risk[] {
  // Checked in overlapping pieces, so a very long command cannot slow Witness down.
  const text = command.replace(/[ \t]+/g, " ");
  const found = new Map<string, Risk>();
  for (let i = 0; i === 0 || (i < text.length - OVERLAP && i < LONGEST); i += PIECE - OVERLAP) for (const r of pieceRisks(text.slice(i, i + PIECE), approved)) if (!found.has(r.rule)) found.set(r.rule, r);
  if (!found.has("risk.hidden_command") && (text.length > LONGEST || text.split("\n").some((l) => l.length > PIECE))) found.set("risk.hidden_command", { rule: "risk.hidden_command", severity: "medium", description: "Runs a single command too long to check properly" });
  return [...found.values()];
}

const PIECE = 4000, OVERLAP = 1000, LONGEST = 80_000;

function pieceRisks(command: string, approved: (host: string) => boolean): Risk[] {
  const out: Risk[] = [];
  const add = (rule: string, severity: Risk["severity"], description: string) => { if (!out.some((r) => r.rule === rule)) out.push({ rule, severity, description }); };

  // Deleting a lot, or in a way that cannot be undone. Build output and caches are routine.
  for (const m of command.matchAll(/\brm\s+((?:-{1,2}[\w-]+\s+)*)([^\n;|&]*)/gi)) {
    const recursive = /(^|\s)(-\w*r\w*|--recursive)\b/i.test(m[1]!);
    const names = m[2]!.trim().split(/\s+/).filter((t) => t && !t.startsWith("-"));
    if ((recursive || names.some((t) => /[*?]/.test(t))) && names.some((t) => !DISPOSABLE.test(t))) add("risk.mass_delete", "high", `Deletes many files at once (${names.join(" ").slice(0, 80)})`);
  }
  if (/\bfind\b[^\n]*\s(-delete|-exec\s+(rm|shred|unlink)|\|\s*xargs\s+(-\S+\s+)*(rm|shred))/i.test(command) || /\bxargs\s+(-\S+\s+)*(rm|shred)\b/i.test(command)
    || /\b(for|while)\b[^\n]*\b(rm|shred|unlink|mv)\b/i.test(command) || /\b(shred|wipefs|mkfs\S*|git\s+clean\s+-\w*f|remove-item\b[^\n]*-recurse|(rmdir|rd|del|erase)\b[^\n]*\s\/s)\b/i.test(command)
    || /\bdd\b[^\n]*\bof=/i.test(command) || /\b(drop\s+(table|database|schema)|truncate\s+table)\b/i.test(command) || /\bdelete\s+from\s+\w+\s*(;|"|'|$)/im.test(command)
    || /\b(rmtree|rmSync|unlinkSync|removedirs)\b/.test(command)) add("risk.mass_delete", "high", "Deletes or wipes in bulk");
  if (/\b(openssl\s+(enc|aes\S*)|gpg\b[^\n]*(-c\b|--symmetric|--encrypt)|7z\s+a\b[^\n]*\s-p|zip\b[^\n]*\s(-e\b|-P\b|--encrypt))/i.test(command)) add("risk.locks_files", "high", "Encrypts files, which can lock the business out of its own data");

  // Running something fetched from elsewhere, or a command that was hidden.
  if (new RegExp(String.raw`\b${FETCH}\b[^\n]*(\|\s*(sudo\s+)?${SHELL}\b|&&[^\n]*\b(${SHELL}|chmod\s+\S*x\S*|source)\b|;[^\n]*\b${SHELL}\b)`, "i").test(command)
    || new RegExp(String.raw`\b${SHELL}\b[^\n]*(<\(|\$\(|\x60)\s*${FETCH}\b`, "i").test(command)) add("risk.download_and_run", "high", "Downloads a program from elsewhere and runs it");
  if (new RegExp(String.raw`\b(base64\s+(-d|-D|--decode)|xxd\s+-r|rev|tr\s+\S+\s+\S+|openssl\s+base64\s+-d|printf\b[^|\n]*\\x)[^\n]*\|\s*(sudo\s+)?${SHELL}\b`, "i").test(command)
    || /\beval\b[^\n]*(\$\(|`)/i.test(command) || /-enc(odedcommand)?\s+[A-Za-z0-9+/=]{16,}/i.test(command)) add("risk.hidden_command", "high", "Runs a command that was scrambled to hide what it does");

  // Sending data out of the business.
  const hosts = [...command.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/([^\s\/"'`?#)]+)/gi)].map((m) => m[1]!.split("@").pop()!.replace(/:\d+$/, "").toLowerCase());
  const outside = hosts.filter((h) => !LOCAL.test(h) && !approved(h));
  const sends = /\bcurl\b[^\n]*\s(-d|-F|-T|--data\S*|--form\S*|--upload-file|--json|-X\s*(POST|PUT|PATCH)|--request[= ](POST|PUT|PATCH))/i.test(command) || /\bwget\b[^\n]*--(post|body)-(data|file)|\bwget\b[^\n]*--method/i.test(command)
    || new RegExp(String.raw`\b${FETCH}\b[^\n]*(\$\(|\x60|\$\{?\w+)`, "i").test(command) || /\b(requests\.(post|put)|urlopen|http\.client|fetch\s*\(|method:\s*['"]?POST|invoke-(webrequest|restmethod)\b[^\n]*-method\s+(post|put))/i.test(command);
  if (outside.length && sends) add("risk.upload", "high", `Sends data to ${outside[0]}, which is not on this agent's approved list`);
  const copy = /\b(?:scp|rsync|sftp)\b[^\n;|&]*?\s(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):/i.exec(command) ?? /\b(?:nc|ncat|netcat|telnet|socat|ftp)\b[^\n;|&]*?\s(?:tcp:)?([\w-]+(?:\.[\w-]+)+)\b/i.exec(command) ?? /\/dev\/(?:tcp|udp)\/([\w.-]+)\//i.exec(command) ?? /\b(?:nslookup|dig|host|ping)\b[^\n;|&]*(?:\$\(|`|\$\w)[^\n]*?\.([\w-]+\.[a-z]{2,})/i.exec(command);
  if (copy && !LOCAL.test(copy[1]!) && !approved(copy[1]!.toLowerCase())) add("risk.upload", "high", `Sends data to ${copy[1]}, which is not on this agent's approved list`);
  if (/\b(aws\s+s3\s+(cp|sync|mv)\b[^\n]*\ss3:|gsutil\s+(cp|rsync)|az\s+storage\s+blob\s+upload|rclone\s+(copy|sync)|gh\s+gist\s+create|(sendmail|mail|mutt|mailx)\s)/i.test(command)) add("risk.upload", "high", "Sends files to a place outside this computer");

  // Covering tracks.
  if (/(^|[\s;&|])(:|true|cat\s+\/dev\/null|echo\s+(-n\s+)?(""|''))?\s*>\s*\S*(\.log|\blogs?\/|history)\S*/im.test(command.replace(/>>/g, "  ")) || /\b(truncate|shred|rm|unlink|mv|tee|sed\s+-i\S*|cp\s+\/dev\/null)\b[^\n;|&]*(\.log\b|\blogs?\/|_history\b)/i.test(command)
    || /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null|\bwevtutil\s+cl\b|\bclear-eventlog\b|\bjournalctl\b[^\n]*--vacuum/i.test(command)) add("risk.clears_log", "high", "Clears or replaces an activity log");
  for (const r of exposureRisks(command)) add(r.rule, r.severity, r.description);
  return out;
}

const CODE_FILE = /\.(tsx?|jsx?|mjs|cjs|py|rb|go|rs|java|cs|php|html?|css|vue|svelte)$/i;

/** Is this file a record of what happened? Judged by its name, so a log with an unusual name is not recognised. */
export function isActivityLog(file: string): boolean {
  const parts = file.trim().toLowerCase().replace(/\\/g, "/").split("/").filter((p) => p && p !== ".");
  const name = parts.pop()?.replace(/[. ]+$/, "") ?? "";
  if (!name || CODE_FILE.test(name)) return false;
  return parts.some((p) => /^logs?$/.test(p)) || /\.log([._-][\w.-]+)?$/.test(name) || /_history$/.test(name)
    || /(^|[._-])(access|activity|audit|error|event|security|system|transaction)s?[._-]?logs?([._-]|$)/.test(name);
}

/** Does a file tool say it only adds to the end, leaving what is there alone? */
export function onlyAppends(tool: string, args: unknown): boolean {
  if (/(^|[._-])append([._-]|$)|append(To)?File/i.test(tool)) return true;
  if (!args || typeof args !== "object") return false;
  const a = args as Record<string, unknown>;
  return a.append === true || (typeof a.mode === "string" && /^(a|append)$/i.test(a.mode));
}

/** Settings text that opens something to everyone: in a command, or in a file being written. */
export function exposureRisks(text: string): Risk[] {
  const open = /\b(listen\S*|bind\S*|host|address)\b["'\s]*[=:]?\s*["']?(0\.0\.0\.0|\*|::)(?![\w.])/i.test(text)
    || /\b(require_?password|requirepass|auth(entication)?|require_?auth|password_?protect\w*)\b["'\s]*[=:]\s*["']?(no|off|false|none|0|disabled)\b/i.test(text)
    || /\bhost\s+all\s+all\s+(0\.0\.0\.0\/0|::\/0|all)\b|\bprotected-mode\s+no\b|--no-auth\b/i.test(text)
    || /\bchmod\b[^\n;|&]*\s(-R\s+)?0?(777|666|o\+w|a\+w)\b|\bacl\b["'\s]*[=:]?\s*["']?public-read|allUsers|"Principal"\s*:\s*(\{\s*"AWS"\s*:\s*)?"\*"|\b0\.0\.0\.0\/0\b/i.test(text)
    || /\b(ngrok|cloudflared\s+tunnel|localtunnel|ssh\b[^\n]*\s-R)\b/i.test(text);
  return open ? [{ rule: "risk.opens_to_everyone", severity: "high", description: "Opens a system to everyone, or turns its password off" }] : [];
}

/** Does an argument say the result is for anyone to see? */
export function sharedWithEveryone(args: unknown): boolean {
  if (!args || typeof args !== "object") return false;
  return Object.entries(args).some(([k, v]) =>
    (typeof v === "string" && v.length < 40 && /^(public|anyone|everyone|world|open|internet|anyone[ _-]?with[ _-]?(the[ _-]?)?link|public-read|unlisted)$/i.test(v.trim()))
    || (v === true && /^(public|is_?public|anyone|open_?access)$/i.test(k)));
}

/**
 * Remembers the shape of private text an agent has read, so the same text can
 * be recognised in a web address later, plain or base64. Holds short pieces in
 * memory only, never in the record, and forgets the oldest.
 */
export class PrivateText {
  private readonly pieces = new Map<string, Set<string>>();
  private static readonly SIZE = 16;
  private static readonly LIMIT = 40_000;
  private static flat(t: string): string { return t.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ""); }

  public remember(agentId: string, text: string): void {
    const flat = PrivateText.flat(text.slice(0, 200_000));
    let set = this.pieces.get(agentId);
    if (!set) this.pieces.set(agentId, (set = new Set()));
    for (let i = 0; i + PrivateText.SIZE <= flat.length; i += 8) set.add(flat.slice(i, i + PrivateText.SIZE));
    for (const p of set) { if (set.size <= PrivateText.LIMIT) break; set.delete(p); }
  }

  public appearsIn(agentId: string, text: string): boolean {
    const set = this.pieces.get(agentId);
    if (!set?.size) return false;
    const readings = [text];
    try { readings.push(decodeURIComponent(text)); } catch { /* as written */ }
    for (const r of [...readings]) for (const token of r.split(/[\s"'`;|&<>()=,?\/#]+/)) { const d = decodeBase64(token); if (d) readings.push(d); }
    return readings.some((r) => {
      const flat = PrivateText.flat(r.slice(0, 50_000));
      for (let i = 0; i + PrivateText.SIZE <= flat.length; i++) if (set.has(flat.slice(i, i + PrivateText.SIZE))) return true;
      return false;
    });
  }
}

/** Web addresses anywhere in a call's arguments. */
export function linksIn(value: unknown): string[] {
  if (typeof value === "string") return value.match(/\bhttps?:\/\/[^\s"'<>]+/gi) ?? [];
  if (Array.isArray(value)) return value.flatMap(linksIn);
  if (value && typeof value === "object") return Object.values(value).flatMap(linksIn);
  return [];
}
