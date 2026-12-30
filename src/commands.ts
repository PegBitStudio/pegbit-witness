/**
 * Approved commands: the only commands an agent may run without a person.
 *
 * Spotting every harmful command is impossible, so this works the other way
 * round. A command is approved when each of its parts (split at && || ; |)
 * matches a listed command word for word. In a listed command, * stands for
 * one ordinary argument: never an option, a full path, a path that climbs up
 * with "..", or anything the shell would expand. A command this cannot read
 * with certainty is not approved.
 *
 * It judges the command's text, not what the program then does. If a listed
 * command runs a file the agent can change, the agent decides what happens.
 */

interface Word { readonly text: string; readonly quoted: boolean }

/** Splits a command into parts and words, or null when a shell might read it differently than we do. */
export function parseCommand(command: string): Word[][] | null {
  const parts: Word[][] = [[]];
  let text = "", open = false, quoted = false;
  const endWord = () => { if (open) parts[parts.length - 1]!.push({ text, quoted }); text = ""; open = false; quoted = false; };
  const s = command.trim();
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === " " || c === "\t") endWord();
    else if (c === "'" || c === '"') {
      const end = s.indexOf(c, i + 1);
      if (end < 0) return null;
      const inside = s.slice(i + 1, end);
      if (/[\r\n\0]/.test(inside) || (c === '"' && /[$`\\!]/.test(inside))) return null;
      text += inside; open = true; quoted = true; i = end;
    } else if (c === ";" || c === "|" || c === "&") {
      const two = s[i + 1] === c;
      // A single & runs in the background, ;; is not a separator, |& also carries errors.
      if ((c === "&" && !two) || (c === ";" && two) || (c === "|" && s[i + 1] === "&")) return null;
      endWord();
      if (!parts[parts.length - 1]!.length) return null;
      parts.push([]);
      if (two) i++;
    } else if (/[A-Za-z0-9_.,:=@%+\/-]/.test(c)) { text += c; open = true; }
    else return null;
  }
  endWord();
  if (!parts[parts.length - 1]!.length) {
    // "ls;" is the same as "ls"; "ls |" and "ls &&" are unfinished.
    if (parts.length > 1 && s.endsWith(";")) parts.pop(); else return null;
  }
  return parts;
}

const climbs = (t: string) => t.split("/").includes("..");

function wordMatches(pattern: string, word: Word): boolean {
  if (!pattern.includes("*")) return pattern === word.text;
  if (climbs(word.text)) return false;
  if (pattern === "*") return word.text !== "" && !/^[-\/~]/.test(word.text) && !/^[A-Za-z]:/.test(word.text);
  // Inside a word, * stays within one folder name.
  const pieces = pattern.split("*");
  let at = 0;
  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i]!;
    if (i === 0) { if (!word.text.startsWith(p)) return false; at = p.length; continue; }
    const last = i === pieces.length - 1;
    const next = last ? word.text.length - p.length : word.text.indexOf(p, at);
    if (next < at || !word.text.startsWith(p, next) || word.text.slice(at, next).includes("/")) return false;
    at = next + p.length;
  }
  return true;
}

/** True when a person has approved this command by listing it. */
export function commandApproved(command: string, approved: readonly string[]): boolean {
  const same = command.trim();
  if (approved.some((a) => a.trim() === same && !a.includes("*"))) return true;
  if (command.length > 10_000) return false;
  const parts = parseCommand(command);
  if (!parts) return false;
  const patterns = approved.map((a) => a.trim().split(/\s+/));
  return parts.every((words) => patterns.some((p) => p.length === words.length && p.every((x, i) => wordMatches(x, words[i]!))));
}

const RUNS_ANYTHING = /^(?:.*\/)?(?:sh|bash|zsh|dash|ash|ksh|fish|cmd|powershell|pwsh|python[\d.]*|node|deno|bun|perl|ruby|php|lua|awk|gawk|sudo|doas|su|env|xargs|eval|exec|source|\.|nohup|setsid|timeout|time|nice|busybox|ssh)(?:\.exe)?$/i;

/** What is wrong with a listed command, or undefined when it is fine. */
export function approvedCommandProblem(pattern: unknown): string | undefined {
  if (typeof pattern !== "string" || !pattern.trim()) return "must be text";
  if (!pattern.includes("*")) return undefined;
  const first = pattern.trim().split(/\s+/)[0]!;
  if (first.includes("*")) return "must start with the name of a program, not *";
  if (RUNS_ANYTHING.test(first)) return `must not use * with ${first}, because it can run anything. List the exact command instead`;
  return undefined;
}
