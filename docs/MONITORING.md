# Knowing when something is wrong

Witness records what your AI apps do. The worst failures are the quiet ones: an app that goes around Witness, a key that stops working, a setting that was never right. This page covers what Witness now tells you itself, and how to check a setup before starting it.

## 1. Records that stop arriving (the silence alert)

Set a limit in minutes, optionally with UTC hours:

```
WITNESS_SILENCE_ALERT=60@23-6,360
```

That means: tell people after 60 minutes without records between 23:00 and 06:00 UTC, and after 360 minutes the rest of the day. A plain `180` is one limit all day. A workspace can set its own with `"silenceAlert": "..."` in `workspaces.json`.

- It counts **calls from your apps** (model calls, tool calls, imported activity). Someone signing in to the console does not count.
- It tells people **once** when the silence starts, and once when records resume. The console shows a red banner while it lasts, and `/api/status` has a `silence` section.
- After a restart it counts from the real last call, not from the restart.
- It cannot tell anyone that **Witness itself** is down. For that, use the outside alarm (`WITNESS_HEARTBEAT_URL`, or `witness watchdog` on another machine).

## 2. Where alerts go, including email

Alerts (blocks, freezes, approvals, silence, a bad provider key) go to every destination you set: Slack, Teams, a webhook, Splunk, syslog, a file, or **email**:

```
WITNESS_SMTP_URL=smtps://user:password@smtp.example.com:465
WITNESS_MAIL_FROM=PegBit Witness <witness@example.com>
WITNESS_ALERT_EMAIL=ops@example.org,owner@example.org
```

Email uses the same mail settings as invitations (see [PEOPLE.md](PEOPLE.md)). The outside watchdog can email too: set the same three variables where it runs. If a silence alert is on and no destination is set, Witness says so in its log, because then nobody would be told.

## 3. The AI provider key held by the gateway

When the gateway holds the provider key (`proxy.upstreamKeyEnv`), apps send no provider key: the gateway puts its own on every call. If that key is wrong, **every call fails**, and an app that falls back to calling the AI directly can hide it. So Witness checks it:

1. **At start-up, without any call:** an Anthropic key starts with `sk-ant-`, an OpenAI key with `sk-`. Anything else (a random string made for Witness itself, a key with a line break) is reported at once, as a log warning, an alert and a banner. The key is never printed.
2. **Shortly after start-up:** Witness asks the provider's free model list whether it accepts the key (Anthropic and OpenAI). If you use another address for the same provider, add `"provider": "anthropic"` (or `"openai"`) to the workspace's `proxy` settings.
3. **On live calls:** if the provider answers 401 or 403 while the gateway's own key was used, it is counted, shown in `/api/status` (`providerKey`), and an alert is sent, at most once an hour.

A refusal that comes from the app's own key (when the gateway holds none) is not an alert about Witness: it is the app's.

Provider responses with an error status are sealed with the HTTP status, a small diagnostic class, and any safe structured provider fields (`type`, `code`, `param`, request ID). The Activity view explains common cases such as invalid requests, authentication failures, rate limits and provider outages. In streaming mode, Witness inspects at most 8 KB of an error response to extract those fields; it still streams the response to the app and seals its hash. It does not store the response body or prompt. A 400 means the provider rejected the request, but the exact cause may still require the provider request ID and the app's request configuration.

To alert on a burst, set `providerErrorAlerts` on a workspace. The default is 5 matching provider errors in 5 minutes, followed by a 15-minute cooldown; set it to `false` to disable, or set `threshold`, `windowSec` and `cooldownSec` to tune it. Alerts go to the workspace's configured destinations. The rolling count is restored from recent evidence at start-up.

### Report a direct-provider fallback

Witness cannot observe an app that calls the provider directly. After an app falls back because the gateway returned `x-witness-source: gateway`, it can report that fact to the Witness server using its agent key. This endpoint records only the provider/model, gateway status, an optional safe request ID and a reason; it never accepts prompts or provider response bodies:

```js
await fetch(`${WITNESS_SERVER_URL}/api/provider-fallback`, {
  method: "POST",
  headers: {
    "content-type": "application/json",
    "x-witness-key": WITNESS_AGENT_KEY,
    "x-witness-workspace": "your-workspace"
  },
  body: JSON.stringify({
    traceId,
    provider: "anthropic",
    model: "claude-haiku-5-5",
    gatewayStatus: response.status,
    gatewaySource: response.headers.get("x-witness-source"),
    reason: "gateway_error"
  })
});
```

Report only after confirming the app actually made the direct fallback call. The entry is explicitly labeled as application-reported: Witness did not observe or control the direct call. Fallback reports also count toward the configured provider-error alert threshold.

## 4. Who answered: `x-witness-source`

Every answer from the gateway carries a header:

| `x-witness-source` | Meaning |
|---|---|
| `gateway` | Witness itself refused or failed: a wrong gateway key (401), a blocked tool call (403), Witness could not record (503), a bad gateway (502) |
| `provider` | The AI provider answered, and Witness only passed it on |

**If your app falls back to calling the AI directly, do it only on `gateway` answers.** A provider's own 401 (a wrong key) says nothing about the gateway, and treating it as a gateway refusal hides the real problem. Count how often the fallback happens: a rising count means something is wrong, and without it nobody is told.

**When a tool call is blocked (403), tell the model with `error.notice`**, and carry on from there. Do not paste `error.verdict` into the conversation: its reasons can hold text an attacker chose, and Witness may then read your own message as an attack.

## 5. Check a setup before starting it: `witness check`

```
witness check --config workspaces.json --env-file .env
witness check --config workspaces.json --env-file .env --online     # also asks the provider about the key
witness check --policy policy.json                                  # a single policy
```

It starts nothing and changes nothing, and lists **every** problem at once: missing or too-short keys, the same key used twice (or the admin key given to an agent), keys written into the file, an invalid policy, an organisation that does not match the evidence already recorded, a provider key that looks wrong, a silence setting it cannot read, email alerts without email sending, a folder that cannot be written, ports already in use or used twice, and settings with typos (a misspelled setting is otherwise ignored silently). Keys are never printed.

It exits with 0 when there are no problems and 1 when there is at least one. Warnings (for example "nobody will be told about alerts") do not fail it. Use `--skip-ports` when Witness is already running on those ports.

Paths in a settings file for a container (`/etc/witness/...`) exist only inside the container. Either run the check inside it:

```
docker compose run --rm --no-deps --entrypoint node witness-staging --experimental-strip-types src/cli.ts check --config /etc/witness/workspaces.json --skip-ports
```

or check a copy of the files on the host with host paths.
