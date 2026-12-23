/**
 * The change notice: what the owners of the AI apps must do when a Witness deployment moves or changes.
 * An app that is not told falls back to calling the AI directly and quietly stops being recorded, so this is
 * written BEFORE the change, and says in plain words what changes for the apps. It never prints a key.
 */
import type { WorkspaceConfig } from "./server.ts";

export interface NoticeInput {
  readonly oldConfig: { workspaces: readonly WorkspaceConfig[] };
  readonly newConfig: { workspaces: readonly WorkspaceConfig[] };
  /** Key variables and their values, only to tell whether a value changed. Never printed. */
  readonly oldEnv?: Readonly<Record<string, string | undefined>>;
  readonly newEnv?: Readonly<Record<string, string | undefined>>;
  readonly oldAddress?: string;
  readonly newAddress?: string;
  readonly when?: string;
}

interface Change { readonly what: string; readonly appsMust: string }

const proxyOf = (w: WorkspaceConfig) => (w as unknown as { proxy?: { port?: number; upstream?: string; upstreamKeyEnv?: string } }).proxy;
const keysOf = (w: WorkspaceConfig) => ((w as unknown as { keys?: { role: string; name: string; keyEnv?: string }[] }).keys ?? []);

export function buildNotice(i: NoticeInput): { changes: Change[]; text: string } {
  const changes: Change[] = [];
  const oldW = new Map(i.oldConfig.workspaces.map((w) => [w.id, w]));
  const newW = new Map(i.newConfig.workspaces.map((w) => [w.id, w]));

  if (i.oldAddress && i.newAddress && i.oldAddress !== i.newAddress)
    changes.push({ what: `The gateway address changes from ${i.oldAddress} to ${i.newAddress}.`, appsMust: "Set the new address as the model base address in every app that uses Witness. Until then those apps cannot reach Witness." });

  for (const id of oldW.keys()) if (!newW.has(id)) changes.push({ what: `The workspace "${id}" no longer exists.`, appsMust: "Apps that sent records to it must be pointed at the workspace that replaces it, or they will not be recorded." });
  for (const id of newW.keys()) if (!oldW.has(id)) changes.push({ what: `A new workspace "${id}" is added.`, appsMust: "Nothing, unless an app is meant to move to it." });

  for (const [id, o] of oldW) {
    const n = newW.get(id);
    if (!n) continue;
    const op = proxyOf(o), np = proxyOf(n);
    if (op?.port !== np?.port) changes.push({ what: `Workspace "${id}": the gateway port changes from ${op?.port ?? "none"} to ${np?.port ?? "none"}.`, appsMust: "Change the port in the apps' gateway address." });
    if (op?.upstream !== np?.upstream) changes.push({ what: `Workspace "${id}": the AI provider address changes (${op?.upstream ?? "none"} to ${np?.upstream ?? "none"}).`, appsMust: "Nothing in the apps, but confirm the apps' request format still matches the new provider." });
    if (!!op?.upstreamKeyEnv !== !!np?.upstreamKeyEnv)
      changes.push({ what: `Workspace "${id}": ${np?.upstreamKeyEnv ? "the gateway now holds the AI provider key" : "the gateway no longer holds the AI provider key"}.`, appsMust: np?.upstreamKeyEnv ? "Apps must stop sending their own provider key: the gateway replaces it." : "Apps must send their own provider key again." });
    const ok = new Map(keysOf(o).map((k) => [`${k.role}/${k.name}`, k])), nk = new Map(keysOf(n).map((k) => [`${k.role}/${k.name}`, k]));
    for (const [name, k] of ok) {
      const next = nk.get(name);
      if (!next) { changes.push({ what: `Workspace "${id}": the ${k.role} key "${k.name}" is removed.`, appsMust: k.role === "agent" ? "Any app using that key stops being accepted. Give it another agent key." : "Whoever used that key must use another." }); continue; }
      if (k.keyEnv !== next.keyEnv) changes.push({ what: `Workspace "${id}": the ${k.role} key "${k.name}" now comes from a different setting (${k.keyEnv} to ${next.keyEnv}).`, appsMust: "Check the value is the one the apps hold." });
      else if (k.keyEnv && i.oldEnv && i.newEnv && (i.oldEnv[k.keyEnv] ?? "") !== (i.newEnv[k.keyEnv] ?? "")) changes.push({ what: `Workspace "${id}": the value of the ${k.role} key "${k.name}" changes (the value is not shown here).`, appsMust: k.role === "agent" ? "Give the new key to every app that uses it, at the same moment." : "Give the new key to the people who use it." });
    }
    for (const [name, k] of nk) if (!ok.has(name)) changes.push({ what: `Workspace "${id}": a new ${k.role} key "${k.name}" is added.`, appsMust: "Nothing, unless an app should use it." });
  }

  const lines = [
    `# Change notice for Witness`,
    i.when ? `Planned for: ${i.when}` : `Planned for: (fill in the date and time)`,
    ``,
    changes.length ? `The apps that use Witness must be told about these changes **before** they happen. An app that is not told may fall back to calling the AI directly, and then stops being recorded without anyone seeing an error.` : `Nothing that the apps can see changes.`,
    ``,
    ...changes.flatMap((c, n) => [`${n + 1}. ${c.what}`, `   **Apps must:** ${c.appsMust}`]),
    ``,
    `## Before, during and after`,
    `- Before: send this to the owner of every app. Get a written answer that they have read it and who will make their change.`,
    `- During: do the change in staging first. Do not change how the apps behave while moving.`,
    `- After: send one real request from each app and look at it in the console. Keep the old setup and volumes for at least 30 days.`,
    `- Apps should fall back to calling the AI directly **only** when the answer has \`x-witness-source: gateway\` (Witness refused or failed), never when the gateway cannot be reached, unless the owner has accepted that risk in writing.`,
    ``,
  ];
  return { changes, text: lines.join("\n") };
}
