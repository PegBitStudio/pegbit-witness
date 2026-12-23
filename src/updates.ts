/**
 * "Is there a newer Witness?" An optional check that only ever READS a small public list of releases.
 *
 * Off unless switched on (WITNESS_UPDATE_CHECK=1). When on, Witness asks one address (WITNESS_UPDATE_URL,
 * by default PegBit's release list) a plain GET about twice a day. What leaves the server: that request,
 * with "PegBit-Witness/<version>" as the user agent. No keys, no evidence, no organisation name, no
 * workspace, no list of people. Nothing is ever downloaded or installed by this: it only shows a notice.
 * Updating stays a deliberate step on the server (see deploy/update-witness.sh), and the image is checked
 * against PegBit's signature there, so a wrong answer from the list cannot make anyone run something unsigned.
 */

export interface ReleaseInfo {
  readonly version: string;
  readonly date?: string;
  /** One sentence for people upgrading, when there is something to know. */
  readonly upgrade?: string;
  /** What changed, in plain words. */
  readonly notes: readonly string[];
}

export interface UpdateStatus {
  readonly enabled: boolean;
  readonly current: string;
  readonly url: string;
  readonly latest?: string;
  readonly updateAvailable: boolean;
  /** Releases newer than the running version, oldest first. */
  readonly releases: readonly ReleaseInfo[];
  readonly checkedAt?: string;
  readonly error?: string;
}

export const DEFAULT_UPDATE_URL = "https://witness.pegbitstudio.com/releases.json";
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,30})?$/;

/** -1, 0 or 1. A pre-release (1.4.0-rc.1) is older than its release (1.4.0). */
export function compareVersions(a: string, b: string): number {
  const split = (v: string) => {
    const [core, pre] = v.split("-", 2) as [string, string | undefined];
    return { nums: core.split(".").map((n) => Number(n)), pre };
  };
  const x = split(a);
  const y = split(b);
  for (let i = 0; i < 3; i++) {
    if ((x.nums[i] ?? 0) !== (y.nums[i] ?? 0)) return (x.nums[i] ?? 0) < (y.nums[i] ?? 0) ? -1 : 1;
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre < y.pre ? -1 : 1;
}

const clean = (s: unknown, max: number) => String(s ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);

/** Reads the release list and keeps only what is newer than `current`. Throws a plain message if the list is not usable. */
export function parseFeed(data: unknown, current: string): { latest: string; releases: ReleaseInfo[] } {
  const list = (data as { releases?: unknown })?.releases;
  if (!Array.isArray(list)) throw new Error("The release list is not in the expected form");
  const releases: ReleaseInfo[] = [];
  for (const r of list.slice(0, 200)) {
    const version = clean((r as { version?: unknown })?.version, 40);
    if (!VERSION.test(version)) continue;
    const date = clean((r as { date?: unknown }).date, 10);
    const upgrade = clean((r as { upgrade?: unknown }).upgrade, 400);
    const notes = Array.isArray((r as { notes?: unknown }).notes) ? ((r as { notes: unknown[] }).notes).slice(0, 12).map((n) => clean(n, 300)).filter(Boolean) : [];
    releases.push({ version, ...(/^\d{4}-\d{2}-\d{2}$/.test(date) ? { date } : {}), ...(upgrade ? { upgrade } : {}), notes });
  }
  const currentIsPre = current.includes("-");
  // Release candidates are only offered to someone already running one.
  const usable = releases.filter((r) => currentIsPre || !r.version.includes("-"));
  const newer = usable.filter((r) => compareVersions(r.version, current) > 0).sort((a, b) => compareVersions(a.version, b.version));
  const latest = usable.length ? usable.reduce((m, r) => (compareVersions(r.version, m) > 0 ? r.version : m), usable[0]!.version) : current;
  return { latest, releases: newer };
}

function checkUrl(raw: string): URL {
  const u = new URL(raw);
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) throw new Error("The update address must start with https://");
  return u;
}

export interface UpdateCheckerOptions {
  readonly enabled: boolean;
  readonly current: string;
  readonly url?: string;
  readonly intervalHours?: number;
  readonly log?: (line: string) => void;
  /** For tests. */
  readonly fetch?: typeof fetch;
  readonly timeoutMs?: number;
}

export class UpdateChecker {
  private readonly opts: UpdateCheckerOptions;
  private timer?: NodeJS.Timeout;
  private state: UpdateStatus;
  private lastNow = 0;
  private reportedError = false;

  constructor(opts: UpdateCheckerOptions) {
    this.opts = opts;
    this.state = { enabled: opts.enabled, current: opts.current, url: opts.url ?? DEFAULT_UPDATE_URL, updateAvailable: false, releases: [] };
  }

  status(): UpdateStatus { return this.state; }

  start(): void {
    if (!this.opts.enabled || this.timer) return;
    // The first look is shortly after start-up, so start-up itself never waits on the network.
    const first = setTimeout(() => { void this.checkNow(); }, 20_000);
    first.unref();
    this.timer = setInterval(() => { void this.checkNow(); }, Math.max(1, this.opts.intervalHours ?? 12) * 3_600_000);
    this.timer.unref();
  }

  stop(): void { if (this.timer) clearInterval(this.timer); this.timer = undefined; }

  /** Looks now (at most once a minute). Never throws: a failure is kept as a plain message. */
  async checkNow(): Promise<UpdateStatus> {
    if (!this.opts.enabled) return this.state;
    if (Date.now() - this.lastNow < 60_000 && this.state.checkedAt) return this.state;
    this.lastNow = Date.now();
    try {
      const url = checkUrl(this.state.url);
      const f = this.opts.fetch ?? fetch;
      const res = await f(url, { headers: { "User-Agent": `PegBit-Witness/${this.opts.current}`, Accept: "application/json" }, signal: AbortSignal.timeout(this.opts.timeoutMs ?? 8000), redirect: "error" });
      if (!res.ok) throw new Error(`The release list answered ${res.status}`);
      const text = await res.text();
      if (text.length > 400_000) throw new Error("The release list is too large");
      const { latest, releases } = parseFeed(JSON.parse(text), this.opts.current);
      this.state = { ...this.state, latest, releases, updateAvailable: releases.length > 0, checkedAt: new Date().toISOString(), error: undefined };
      this.reportedError = false;
    } catch (err) {
      const message = err instanceof Error ? (err.name === "TimeoutError" ? "The release list did not answer in time" : err.message) : String(err);
      this.state = { ...this.state, checkedAt: new Date().toISOString(), error: message };
      // Say it once in the log, not every twelve hours.
      if (!this.reportedError) { this.reportedError = true; this.opts.log?.(`[Updates] Could not check for a newer version: ${message}`); }
    }
    return this.state;
  }
}
