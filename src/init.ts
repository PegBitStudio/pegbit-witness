/**
 * `witness init <name>`: writes a deployment folder, built the way deployments should be built:
 * a live service and a staging service side by side, their own evidence volumes, role keys (not one shared
 * key), a starter policy in WATCH mode, the gateway holding the AI provider key, an alert and a silence limit,
 * ports bound to the machine only, HTTPS in front, and a README that says what to do in what order.
 *
 * Nothing here contains a real key. `--generate-env` writes a .env with freshly generated keys for convenience:
 * that file must stay on the server it was made for.
 */
import nodeCrypto from "node:crypto";
import { findStarter, starterPolicy, STARTERS } from "./starters.ts";
import { validatePolicy } from "./workspace.ts";

export interface InitOptions {
  /** Organisation name: lowercase letters, digits, dashes. It becomes the tenant and cannot change once evidence exists. */
  readonly name: string;
  readonly starter?: string;
  /** Your domain, for the console and gateway addresses (witness.<domain>). */
  readonly domain?: string;
  readonly provider?: "anthropic" | "openai";
  /** Let apps keep their own provider key instead of the gateway holding one. */
  readonly appsBringKey?: boolean;
  /** Image version for both services. */
  readonly version: string;
  /** The update script's text, when it is available. */
  readonly updateScript?: string;
}

export interface InitResult {
  readonly files: Readonly<Record<string, string>>;
  /** Names of the files that need a +x. */
  readonly executable: readonly string[];
  /** Every variable the .env needs, so --generate-env can fill the keys. */
  readonly keyVariables: readonly string[];
  readonly prefix: string;
}

const upperName = (name: string) => name.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_|_$/g, "");
const ROLES = [["agent", "AGENT", "-agents"], ["auditor", "AUDITOR", "-audit"], ["approver", "APPROVER", "-approvers"], ["operator", "OPERATOR", "-operators"]] as const;

function workspaceFile(o: { id: string; label: string; stage: "LIVE" | "STAGING"; prefix: string; upstream: string; provider: string; holdsKey: boolean; port: number }): string {
  const keys = ROLES.map(([role, envRole, suffix]) => ({ role, name: `${o.id}${suffix}`, keyEnv: `${o.prefix}_${o.stage}_${envRole}_KEY` }));
  return JSON.stringify({
    workspaces: [{
      id: o.id, name: o.label, dataDir: `/data/witness/${o.id}`, policy: `policy.${o.stage.toLowerCase()}.json`, keys,
      proxy: { port: o.port, upstream: o.upstream, provider: o.provider, ...(o.holdsKey ? { upstreamKeyEnv: `${o.prefix}_${o.stage}_PROVIDER_KEY` } : {}) },
      alerts: [{ type: "file", path: `/data/witness/${o.id}/alerts.jsonl` }],
      silenceAlert: "360",
    }],
  }, null, 2) + "\n";
}

function composeFile(o: { stage: "LIVE" | "STAGING"; name: string; prefix: string; consolePort: number; gatewayPort: number; innerGateway: number; holdsKey: boolean }): string {
  const s = o.stage;
  const lower = s.toLowerCase();
  const keyLines = ROLES.map(([, envRole]) => `      - ${o.prefix}_${s}_${envRole}_KEY=\${${o.prefix}_${s}_${envRole}_KEY:?set ${o.prefix}_${s}_${envRole}_KEY in .env}`);
  return [
    `# PegBit Witness for ${o.name}: the ${lower} service. Read README.md first.`,
    `# Ports are bound to this machine only (127.0.0.1). HTTPS is put in front by Caddy (see Caddyfile.snippet).`,
    `# Update with: ./update-witness.sh --file docker-compose.${lower}.yml --service witness-${lower} --var WITNESS_${s}_VERSION <version>`,
    ``,
    `services:`,
    `  witness-${lower}:`,
    `    image: ghcr.io/pegbitstudio/witness:\${WITNESS_${s}_VERSION:?set WITNESS_${s}_VERSION in .env}`,
    `    container_name: ${o.name}-witness-${lower}`,
    `    restart: unless-stopped`,
    `    read_only: true`,
    `    tmpfs: ["/tmp"]`,
    `    security_opt: ["no-new-privileges:true"]`,
    `    mem_limit: 512m`,
    `    cpus: 1.0`,
    `    logging:`,
    `      driver: json-file`,
    `      options: { max-size: "50m", max-file: "5" }`,
    `    command: ["--config", "/etc/witness/workspaces.${lower}.json", "--port", "3001", "--secure-cookies", "--trust-proxy"]`,
    `    environment:`,
    `      - WITNESS_API_KEY=\${${o.prefix}_${s}_ADMIN_KEY:?set ${o.prefix}_${s}_ADMIN_KEY in .env}`,
    ...keyLines,
    ...(o.holdsKey ? [`      - ${o.prefix}_${s}_PROVIDER_KEY=\${${o.prefix}_${s}_PROVIDER_KEY:?set ${o.prefix}_${s}_PROVIDER_KEY in .env}`] : []),
    `      - WITNESS_DASHBOARD_URL=\${WITNESS_${s}_DASHBOARD_URL:?set WITNESS_${s}_DASHBOARD_URL in .env}`,
    `      - WITNESS_HEARTBEAT_URL=\${WITNESS_${s}_HEARTBEAT_URL:-}`,
    `      - WITNESS_SILENCE_ALERT=\${WITNESS_SILENCE_ALERT:-}`,
    `      - WITNESS_ALERT_EMAIL=\${WITNESS_ALERT_EMAIL:-}`,
    `      - WITNESS_SMTP_URL=\${WITNESS_SMTP_URL:-}`,
    `      - WITNESS_MAIL_FROM=\${WITNESS_MAIL_FROM:-}`,
    `      - WITNESS_UPDATE_CHECK=\${WITNESS_UPDATE_CHECK:-}`,
    ...(s === "LIVE" ? [`      - WITNESS_RECEIPT_COPY_S3=\${WITNESS_RECEIPT_COPY_S3:-}`, `      - AWS_ACCESS_KEY_ID=\${AWS_ACCESS_KEY_ID:-}`, `      - AWS_SECRET_ACCESS_KEY=\${AWS_SECRET_ACCESS_KEY:-}`] : []),
    `    volumes:`,
    `      - witness-${lower}-evidence:/data/witness`,
    `      - ./workspaces.${lower}.json:/etc/witness/workspaces.${lower}.json:ro`,
    `      - ./policy.${lower}.json:/etc/witness/policy.${lower}.json:ro`,
    `    ports:`,
    `      - "127.0.0.1:${o.consolePort}:3001"   # console and API (Caddy sends HTTPS here)`,
    `      - "127.0.0.1:${o.gatewayPort}:${o.innerGateway}"   # model gateway (Caddy sends HTTPS here)`,
    ``,
    `volumes:`,
    `  witness-${lower}-evidence:`,
    `    name: ${o.name}-witness-${lower}-evidence`,
    ``,
  ].join("\n");
}

/** Runs `witness` from the published image, in the current folder, as the current user. */
export const witnessAlias = (version: string): string =>
  `alias witness='docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work --entrypoint node ghcr.io/pegbitstudio/witness:${version} --experimental-strip-types /app/src/cli.ts'`;

export function buildDeployment(o: InitOptions): InitResult {
  const name = o.name;
  const policyLive = starterPolicy(o.starter ?? "model-only", name, `${name}-ai`);
  const starter = findStarter(o.starter ?? "model-only")!;
  for (const e of validatePolicy(policyLive)) throw new Error(`The starter policy is not valid: ${e}`);
  const prefix = upperName(name);
  const provider = o.provider ?? "anthropic";
  const upstream = provider === "openai" ? "https://api.openai.com" : "https://api.anthropic.com";
  const holdsKey = !o.appsBringKey;
  const domain = o.domain ?? "example.org";
  const liveHost = `witness.${domain}`;
  const stagingHost = `witness-staging.${domain}`;
  const ports = { live: { console: 7901, gateway: 7902 }, staging: { console: 7904, gateway: 7905 } };
  const policyStaging = { ...policyLive, systemId: `${name}-ai-staging` };

  const files: Record<string, string> = {
    "docker-compose.live.yml": composeFile({ stage: "LIVE", name, prefix, consolePort: ports.live.console, gatewayPort: ports.live.gateway, innerGateway: 8081, holdsKey }),
    "docker-compose.staging.yml": composeFile({ stage: "STAGING", name, prefix, consolePort: ports.staging.console, gatewayPort: ports.staging.gateway, innerGateway: 8082, holdsKey }),
    "workspaces.live.json": workspaceFile({ id: name, label: `${name} (live)`, stage: "LIVE", prefix, upstream, provider, holdsKey, port: 8081 }),
    "workspaces.staging.json": workspaceFile({ id: `${name}-staging`, label: `${name} (staging)`, stage: "STAGING", prefix, upstream, provider, holdsKey, port: 8082 }),
    "policy.live.json": JSON.stringify(policyLive, null, 2) + "\n",
    "policy.staging.json": JSON.stringify(policyStaging, null, 2) + "\n",
  };

  // Every variable, in the order a person fills them in.
  const keyVars: string[] = [];
  const envLines: string[] = [
    `# ${name}: settings. Copy to .env on the server and fill in. Never commit or send .env. Then: chmod 600 .env`,
    `# Make every key with:  openssl rand -hex 32     (a different one on every line, at least 16 characters)`,
    ``,
    `# Which Witness version each service runs. Update staging first (see README).`,
    `WITNESS_LIVE_VERSION=${o.version}`,
    `WITNESS_STAGING_VERSION=${o.version}`,
    ``,
    `# Where people open the console (Caddy puts HTTPS in front).`,
    `WITNESS_LIVE_DASHBOARD_URL=https://${liveHost}/console/`,
    `WITNESS_STAGING_DASHBOARD_URL=https://${stagingHost}/console/`,
  ];
  for (const stage of ["LIVE", "STAGING"] as const) {
    envLines.push(``, `# ${stage} keys. The admin key is the emergency key: nobody uses it day to day. The AI apps hold ONLY the agent key.`);
    const names = [`${prefix}_${stage}_ADMIN_KEY`, ...ROLES.map(([, r]) => `${prefix}_${stage}_${r}_KEY`)];
    for (const n of names) { envLines.push(`${n}=`); keyVars.push(n); }
    if (holdsKey) envLines.push(`# The real ${provider === "openai" ? "OpenAI" : "Anthropic"} key. The gateway holds it, so the apps never do. ${provider === "openai" ? "Starts with sk-." : "Starts with sk-ant-."}`, `${prefix}_${stage}_PROVIDER_KEY=`);
    envLines.push(`# Optional: an outside uptime service that Witness pings every minute (Healthchecks.io, Better Stack, Cronitor).`, `WITNESS_${stage}_HEARTBEAT_URL=`);
  }
  envLines.push(
    ``, `# Tell people when records stop arriving: minutes, optionally with UTC hours. 60@23-6,360 = 60 minutes at night, 360 by day.`, `WITNESS_SILENCE_ALERT=360`,
    ``, `# Email for invitations and alerts (any mail service). Leave empty to switch off.`, `WITNESS_SMTP_URL=`, `WITNESS_MAIL_FROM=`, `WITNESS_ALERT_EMAIL=`,
    ``, `# Show a notice in the console when a newer Witness exists (reads a public list; installs nothing). 1 = on.`, `WITNESS_UPDATE_CHECK=`,
    ``, `# Write-once copies of timestamp receipts (S3 Object Lock, compliance mode): "bucket@region/prefix/". Recommended for live.`, `WITNESS_RECEIPT_COPY_S3=`, `AWS_ACCESS_KEY_ID=`, `AWS_SECRET_ACCESS_KEY=`, ``,
  );
  files[".env.example"] = envLines.join("\n");

  files["Caddyfile.snippet"] = [
    `# Add to the server's Caddyfile. Caddy gets and renews the HTTPS certificates by itself (ports 80 and 443 must stay open).`,
    `# Point DNS for ${liveHost} and ${stagingHost} at this server first.`,
    ``,
    `(witness_security) {`, `\theader {`,
    `\t\tStrict-Transport-Security "max-age=63072000; includeSubDomains"`,
    `\t\tContent-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; media-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"`,
    `\t\tX-Frame-Options DENY`, `\t\tX-Content-Type-Options nosniff`, `\t\tReferrer-Policy no-referrer`, `\t\t-Server`, `\t}`, `}`,
    ``,
    `${liveHost} {`, `\timport witness_security`, `\treverse_proxy 127.0.0.1:${ports.live.console} {`, `\t\tflush_interval -1`, `\t}`, `}`,
    ``, `# Live model gateway: apps use https://${liveHost}:8443 as their model base address.`,
    `${liveHost}:8443 {`, `\timport witness_security`, `\treverse_proxy 127.0.0.1:${ports.live.gateway} {`, `\t\tflush_interval -1`, `\t}`, `}`,
    ``,
    `${stagingHost} {`, `\timport witness_security`, `\treverse_proxy 127.0.0.1:${ports.staging.console} {`, `\t\tflush_interval -1`, `\t}`, `}`,
    ``, `# Staging model gateway: https://${stagingHost}:8444`,
    `${stagingHost}:8444 {`, `\timport witness_security`, `\treverse_proxy 127.0.0.1:${ports.staging.gateway} {`, `\t\tflush_interval -1`, `\t}`, `}`, ``,
  ].join("\n");

  files["README.md"] = [
    `# Witness for ${name}`,
    ``,
    `Two services on one server: **live** and **staging**. Staging runs a new Witness version first; live moves after staging looks good.`,
    `Starter policy: **${starter.label}**. ${starter.forWho}`,
    ``,
    `## What to know about this starter`,
    ...starter.notes.map((n) => `- ${n}`),
    `- It starts in **watch** mode: it records everything and blocks nothing. Switch to enforce after a watch week.`,
    `- \`tenantId\` is \`${name}\`. It **cannot change** once evidence exists.`,
    ``,
    `## Steps, in this order`,
    ``,
    `1. **Get the image.** \`docker pull ghcr.io/pegbitstudio/witness:${o.version}\`. It is public: no account or token is needed.`,
    `2. **Check it is genuine.** Use the check in [UPDATING.md](https://github.com/PegBitStudio/pegbit-witness/blob/main/docs/UPDATING.md), or let \`./update-witness.sh\` do it.`,
    `3. **Make \`.env\`.** \`cp .env.example .env\`, \`chmod 600 .env\`, fill every empty line (\`openssl rand -hex 32\` for each key, a different one each time).${holdsKey ? ` Put the real ${provider === "openai" ? "OpenAI" : "Anthropic"} key on the PROVIDER_KEY lines.` : ""}`,
    `4. **Check the setup before starting.** If \`witness\` is not a command on this machine, add the shortcut under "The \`witness\` command" below first. \`witness check --config workspaces.staging.json --env-file .env --container-paths --online\` (and the same for live). It lists every problem at once and prints no keys. (Notes about \`WITNESS_API_KEY\` and \`WITNESS_DASHBOARD_URL\` can be ignored here: the compose file sets them from the STAGING/LIVE lines in \`.env\`.)`,
    `5. **Add the HTTPS entries** from \`Caddyfile.snippet\` to Caddy. Point DNS at this server.`,
    `6. **Start staging first:** \`docker compose -f docker-compose.staging.yml up -d\`, then \`curl -s http://127.0.0.1:${ports.staging.console}/api/health\` (should say ok).`,
    `7. **Sign in once with the admin key**, open **People**, and invite yourself as Administrator. Then invite the rest. Switch shared keys off when everyone has their own sign-in.`,
    `8. **Point ONE staging app at the staging gateway** (\`https://${stagingHost}:8444\`, the staging agent key) and test. Calls appear in the console.`,
    `9. **Get approval of what you tested**, then start live: \`docker compose -f docker-compose.live.yml up -d\`.`,
    `10. **Set up the outside alarm** (\`WITNESS_LIVE_HEARTBEAT_URL\`, and the silence alert) **before** you connect the live apps. An app that falls back to calling the AI directly will not tell anyone Witness is broken.`,
    `11. **Connect the live apps last**, with the live agent key and \`https://${liveHost}:8443\`. Send one real request and look at it in the console.`,
    ``,
    `## The \`witness\` command`,
    `You only need Docker. Run this once in your terminal, then use \`witness ...\` from this folder:`,
    ``,
    "```bash",
    witnessAlias(o.version),
    "```",
    ``,
    `## Rules that keep this clean`,
    `- Never change addresses, ports, keys or workspace names without a **change notice** to whoever owns the apps (\`witness upgrade-notice\` writes one).`,
    `- Update staging first, with \`update-witness.sh\`. It checks the signature, backs up, restarts, checks health and goes back by itself on failure.`,
    `- Keep every old volume and backup for at least 30 days.`,
    `- Apps: have each feature send its name in the \`x-system-id\` header, and fall back to calling the AI directly **only** when the answer has \`x-witness-source: gateway\`.`,
    ``,
    `## Files`,
    `- \`docker-compose.live.yml\`, \`docker-compose.staging.yml\`: the two services (ports on this machine only).`,
    `- \`workspaces.*.json\`, \`policy.*.json\`: who can do what. Edit the policy through the console after the first start: the file is read only once.`,
    `- \`.env.example\`: every setting, with no values.`,
    `- \`Caddyfile.snippet\`: HTTPS for the console and gateway.`,
    `- \`update-witness.sh\`: safe updates. \`docs/MONITORING.md\` in the Witness repository explains alerts, the silence limit and \`witness check\`.`,
    ``,
  ].join("\n");

  const executable: string[] = [];
  if (o.updateScript) { files["update-witness.sh"] = o.updateScript; executable.push("update-witness.sh"); }
  return { files, executable, keyVariables: keyVars, prefix };
}

/** Random keys for a .env, one per variable. */
export function generateKeys(variables: readonly string[]): Record<string, string> {
  return Object.fromEntries(variables.map((v) => [v, nodeCrypto.randomBytes(32).toString("hex")]));
}

export function starterIds(): string { return STARTERS.map((s) => s.id).join(", "); }
