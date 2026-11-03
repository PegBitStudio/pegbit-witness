/**
 * Which Witness is running: the release version from package.json, and the
 * commit the image was built from (set by the release build).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

function readVersion(): string {
  try {
    const file = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json");
    return (JSON.parse(fs.readFileSync(file, "utf-8")) as { version?: string }).version ?? "unknown";
  } catch {
    return "unknown";
  }
}

export const WITNESS_VERSION = process.env.WITNESS_VERSION || readVersion();
export const WITNESS_COMMIT = process.env.WITNESS_COMMIT || "";

/** e.g. "1.1.0 (3fa9c21)" */
export function versionLabel(): string {
  return `${WITNESS_VERSION}${WITNESS_COMMIT ? ` (${WITNESS_COMMIT.slice(0, 7)})` : ""}`;
}
