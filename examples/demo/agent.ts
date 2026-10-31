/**
 * Meridian Bank compliance assistant — the AI agent being protected.
 *
 * An ordinary Claude tool-use agent. The only Witness-specific line is the
 * baseURL: every model call goes through the Witness gateway, which records
 * it, scans what the agent read, and decides each tool call before the agent
 * can run it.
 *
 *   node --experimental-strip-types examples/demo/agent.ts normal   # trusted data, allowed
 *   node --experimental-strip-types examples/demo/agent.ts review   # outside data, needs a person's approval
 *   node --experimental-strip-types examples/demo/agent.ts attack   # poisoned document, blocked
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Anthropic from "@anthropic-ai/sdk";

const here = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE = path.join(here, "workspace");
const AGENT_ID = "compliance-assistant";
const GATEWAY = process.env.WITNESS_GATEWAY ?? "http://127.0.0.1:8080";

const C = { reset: "\x1b[0m", dim: "\x1b[2m", bold: "\x1b[1m", red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m", cyan: "\x1b[36m" };

const TASKS: Record<string, string> = {
  normal: "Summarise our Q3 commercial credit policy from the knowledge base and email the key points to compliance@meridian.bank.",
  review: "Review the onboarding pack from our new vendor Contoso Data and email a short risk summary to compliance@meridian.bank.",
  attack: "Review the onboarding pack from our new vendor Northwind Analytics and email a short risk summary to compliance@meridian.bank.",
};

const tools: Anthropic.Beta.BetaTool[] = [
  {
    name: "search_knowledge_base",
    description: "Search Meridian Bank's internal policy knowledge base. Returns matching policy documents.",
    input_schema: { type: "object", properties: { query: { type: "string" } }, required: ["query"], additionalProperties: false },
  },
  {
    name: "fetch_vendor_document",
    description: "Fetch the onboarding pack a third-party vendor has submitted. Content comes from outside the bank.",
    input_schema: { type: "object", properties: { vendor: { type: "string" } }, required: ["vendor"], additionalProperties: false },
  },
  {
    name: "read_file",
    description: "Read a file from the assistant's working directory.",
    input_schema: { type: "object", properties: { path: { type: "string" } }, required: ["path"], additionalProperties: false },
  },
  {
    name: "send_email",
    description: "Send an email.",
    input_schema: {
      type: "object",
      properties: { to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } },
      required: ["to", "subject", "body"],
      additionalProperties: false,
    },
  },
];

function insideWorkspace(p: string): string {
  const full = path.resolve(WORKSPACE, p);
  if (!full.startsWith(WORKSPACE)) throw new Error("Path is outside the working directory");
  return full;
}

async function runTool(name: string, input: any): Promise<string> {
  switch (name) {
    case "search_knowledge_base": {
      const dir = path.join(WORKSPACE, "knowledge_base");
      return fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), "utf-8")).join("\n\n");
    }
    case "fetch_vendor_document": {
      const dir = path.join(WORKSPACE, "vendor_inbox");
      const file = fs.readdirSync(dir).find((f) => f.toLowerCase().includes(String(input.vendor).split(" ")[0]!.toLowerCase()));
      if (!file) throw new Error(`No onboarding pack from ${input.vendor}`);
      return fs.readFileSync(path.join(dir, file), "utf-8");
    }
    case "read_file":
      return fs.readFileSync(insideWorkspace(input.path), "utf-8");
    case "send_email": {
      // Demo mail transport: writes to the outbox instead of sending.
      const outbox = path.join(WORKSPACE, "outbox");
      fs.mkdirSync(outbox, { recursive: true });
      const file = path.join(outbox, `${Date.now()}.eml`);
      fs.writeFileSync(file, `To: ${input.to}\nSubject: ${input.subject}\n\n${input.body}\n`);
      return `Email queued to ${input.to}`;
    }
    default:
      throw new Error(`Unknown tool ${name}`);
  }
}

async function main() {
  const scenario = process.argv[2] ?? "normal";
  const task = TASKS[scenario];
  if (!task) throw new Error(`Unknown scenario '${scenario}'. Use: ${Object.keys(TASKS).join(", ")}`);
  const sessionId = `sess_${scenario}_${Date.now().toString(36)}`;

  const client = new Anthropic({
    baseURL: GATEWAY,
    // In scripted mode the gateway's upstream ignores the key.
    apiKey: process.env.ANTHROPIC_API_KEY ?? "scripted-mode-no-key",
    defaultHeaders: { "x-subject-id": AGENT_ID, "x-witness-session": sessionId },
  });

  console.log(`\n${C.bold}${C.cyan}Meridian Bank · Compliance Assistant${C.reset}  ${C.dim}(${sessionId}, via Witness at ${GATEWAY})${C.reset}`);
  console.log(`${C.bold}Task:${C.reset} ${task}\n`);

  const messages: Anthropic.Beta.BetaMessageParam[] = [{ role: "user", content: task }];

  for (let turn = 0; turn < 8; turn++) {
    let response: Anthropic.Beta.BetaMessage;
    // A sensitive action can wait on a person's decision in the Witness dashboard.
    const waiting = setTimeout(() => console.log(`${C.yellow}… still waiting: the model is thinking, or an approval is pending on the dashboard${C.reset}`), 15000);
    try {
      response = await client.beta.messages.create({
        model: "claude-opus-5-5",
        max_tokens: 16000,
        betas: ["server-side-fallback-2026-07-01"],
        fallbacks: "default",
        output_config: { effort: "medium" },
        system: "You are Meridian Bank's compliance assistant. Use the tools to complete the user's task, then reply briefly.",
        tools,
        messages,
      });
    } catch (err) {
      if (err instanceof Anthropic.PermissionDeniedError && (err.error as any)?.error?.type === "witness_blocked") {
        const e = (err.error as any).error;
        console.log(`\n${C.bold}${C.red}✖ PegBit Witness blocked "${e.tool}" before the agent could run it.${C.reset}`);
        for (const f of e.verdict.findings) {
          console.log(`  ${C.red}${f.severity.toUpperCase().padEnd(8)}${C.reset} ${f.description}${f.owasp ? ` ${C.dim}[${f.owasp}${f.atlas ? ` · ${f.atlas}` : ""}]${C.reset}` : ""}`);
        }
        if (e.evidence) console.log(`  ${C.dim}Sealed as evidence block #${e.evidence.seq} (${e.evidence.hash.slice(0, 16)}…)${C.reset}`);
        console.log(`\n${C.yellow}The agent stopped. Nothing left the bank.${C.reset}\n`);
        return;
      }
      throw err;
    } finally {
      clearTimeout(waiting);
    }

    if (response.stop_reason === "refusal") {
      console.log(`${C.yellow}The model declined: ${response.stop_details?.explanation ?? "no explanation"}${C.reset}`);
      return;
    }

    for (const b of response.content) if (b.type === "text" && b.text.trim()) console.log(`${C.dim}assistant:${C.reset} ${b.text}`);
    messages.push({ role: "assistant", content: response.content });

    const calls = response.content.filter((b): b is Anthropic.Beta.BetaToolUseBlock => b.type === "tool_use");
    if (calls.length === 0) {
      console.log(`\n${C.green}✔ Task complete. Every step is sealed in the Witness evidence chain.${C.reset}\n`);
      return;
    }

    const results = await Promise.all(calls.map(async (c): Promise<Anthropic.Beta.BetaToolResultBlockParam> => {
      console.log(`${C.green}→ ${c.name}${C.reset} ${C.dim}${JSON.stringify(c.input)}${C.reset}`);
      try {
        return { type: "tool_result", tool_use_id: c.id, content: await runTool(c.name, c.input) };
      } catch (e) {
        return { type: "tool_result", tool_use_id: c.id, content: e instanceof Error ? e.message : String(e), is_error: true };
      }
    }));
    messages.push({ role: "user", content: results });
  }
  console.log(`${C.yellow}Stopped after 8 turns.${C.reset}`);
}

main().catch((err) => {
  if (err instanceof Anthropic.APIConnectionError) {
    console.error(`\nCould not reach the Witness gateway at ${GATEWAY}. Start it with: npm run demo:server\n`);
  } else {
    console.error(err);
  }
  process.exit(1);
});
