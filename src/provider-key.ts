/**
 * Checking the AI provider key a gateway holds, so a wrong key is found when Witness starts and not after
 * every call has quietly failed. Works for the two providers whose key formats are well known; anything else
 * is left alone (no guessing).
 */
export type ProviderKind = "anthropic" | "openai" | "unknown";

export function providerKind(upstream: string, explicit?: string): ProviderKind {
  if (explicit === "anthropic" || explicit === "openai") return explicit;
  let host = "";
  try { host = new URL(upstream).hostname; } catch { return "unknown"; }
  if (host === "api.anthropic.com" || host.endsWith(".anthropic.com")) return "anthropic";
  if (host === "api.openai.com" || host.endsWith(".openai.com")) return "openai";
  return "unknown";
}

const NAMES: Record<ProviderKind, string> = { anthropic: "Anthropic", openai: "OpenAI", unknown: "the AI provider" };

/** A plain reason when the key cannot be right for this provider, or null. Never includes the key itself. */
export function keyShapeProblem(kind: ProviderKind, key: string): string | null {
  const k = key.trim();
  if (!k) return "The provider key is empty.";
  if (/\s/.test(k)) return "The provider key contains a space or a line break. Check how it was copied into the settings.";
  if (kind === "anthropic" && !/^sk-ant-/.test(k)) return `This does not look like an ${NAMES[kind]} key. They start with "sk-ant-". A random string made for Witness itself (a Witness key) cannot be used here.`;
  if (kind === "openai" && !/^sk-/.test(k)) return `This does not look like an ${NAMES[kind]} key. They start with "sk-".`;
  return null;
}

export interface ProbeResult {
  /** ok: the provider accepted it. rejected: it said 401 or 403. unknown: we could not tell (no network, an unusual answer). */
  readonly state: "ok" | "rejected" | "unknown";
  readonly status?: number;
  readonly detail?: string;
}

/** Asks the provider for its model list, which costs nothing and needs only a valid key. */
export async function probeProviderKey(input: { upstream: string; key: string; kind: ProviderKind; fetch?: typeof fetch; timeoutMs?: number }): Promise<ProbeResult> {
  if (input.kind === "unknown") return { state: "unknown", detail: "Not a provider whose keys Witness can test." };
  const url = new URL("/v1/models", input.upstream);
  const headers: Record<string, string> = input.kind === "anthropic"
    ? { "x-api-key": input.key, "anthropic-version": "2023-06-01" }
    : { Authorization: `Bearer ${input.key}` };
  try {
    const res = await (input.fetch ?? fetch)(url, { headers: { ...headers, Accept: "application/json", "User-Agent": "PegBit-Witness-key-check" }, signal: AbortSignal.timeout(input.timeoutMs ?? 8000), redirect: "error" });
    await res.arrayBuffer().catch(() => undefined);
    if (res.status === 401 || res.status === 403) return { state: "rejected", status: res.status };
    if (res.ok) return { state: "ok", status: res.status };
    return { state: "unknown", status: res.status, detail: `The provider answered ${res.status}.` };
  } catch (err) {
    return { state: "unknown", detail: err instanceof Error ? err.message : String(err) };
  }
}

export function providerName(kind: ProviderKind): string { return NAMES[kind]; }
