# Keeping Witness out of an agent's reach

Witness can only oversee an agent the agent cannot switch off, change or go around. Its rules block those attempts, but the first line of defence is **where Witness runs**. An agent can't stop a system it has no access to.

This guide sets that up. Do all of it before turning on blocking for agents that can run commands.

## The five rules

| # | Rule | Why |
|---|---|---|
| 1 | **Run Witness on its own machine or container, under its own account.** Agents never get admin rights there, shell access to it, or the Docker socket. | An agent with rights on the machine could stop the process from outside Witness's view. |
| 2 | **Agents reach the AI model only through the Witness gateway.** A firewall rule allows the agents' machines to reach the AI provider's addresses only from the Witness host. | Otherwise an agent can call the model directly and skip every check. |
| 3 | **Witness holds the real AI keys.** Set the provider key on the gateway (`WITNESS_UPSTREAM_KEY`, or `proxy.upstreamKeyEnv` per workspace). Agents get only their Witness agent key. | An agent that holds the provider key can always go around Witness. One that doesn't, can't. |
| 4 | **Fail-safe, not fail-open.** If Witness can't be reached, the agent must stop, not call the model directly. | Otherwise stopping Witness switches off oversight instead of stopping the agent. |
| 5 | **An outside alarm.** Run `witness watchdog` on a *different* machine, and set `WITNESS_HEARTBEAT_URL` to an uptime service. | Witness can't report its own death. Something outside it must notice. |

## Rule 1: separate host

- Use a dedicated VM or container host. Docker: a separate compose project, not shared with agent containers.
  - Never mount `/var/run/docker.sock` into an agent's container.
  - Run Witness read-only, with `no-new-privileges` (as `deploy/docker-compose.yml` does).
- Use a separate service account. Agents' accounts get no `sudo` and no rights to Witness's data folder.
- Keep evidence and receipt copies on storage the agent hosts can't write to. Use the off-server copies (S3 Object Lock or a WORM share) so even the Witness host's admins can't remove the latest proof.

## Rule 2: one way out

Allow outbound traffic to AI providers only from the Witness host:

- `api.anthropic.com`, `api.openai.com`, `*.openai.azure.com`, `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, `bedrock-runtime.*.amazonaws.com` and any others you use.
- On agent hosts, block those addresses and allow only the Witness gateway's address and port.

Witness also blocks, as a second line:
- Commands that call those addresses directly.
- Commands that change model addresses, proxy settings, firewall rules, routes or the hosts file (`containment.bypass_oversight`).

Add your own provider addresses with `"oversight": { "modelHosts": ["llm.internal.example"] }`.

## Rule 3: keys held back

```bash
# Single workspace
WITNESS_UPSTREAM_KEY=<provider key> witness serve --policy policy.json --proxy-port 8080
```

```json
// workspaces.json: the key lives in an environment variable, never in the file
"proxy": { "port": 8081, "upstream": "https://api.anthropic.com", "upstreamKeyEnv": "APP_ANTHROPIC_KEY" }
```

Whatever key an agent sends is removed, and Witness's key is used. Then **remove the provider key from the agents' configuration** and rotate it, so any copy an agent may have kept stops working.

**One key per agent, tied to its name.** Agents that share a key can use each other's names, so a frozen agent could carry on as a colleague. Give each agent its own key and list the name it may use:

```json
{ "role": "agent", "name": "office-key", "keyEnv": "OFFICE_AGENT_KEY", "agents": ["office-bot"] }
```

Single workspace: `WITNESS_AGENT_KEYS="office-key[office-bot]:<key>,ops-key[ops-*]:<key>"`. `ops-*` allows a family of names; a frozen member could still use another name in its own family, so prefer exact names. A key with no names listed may use any.

## What Witness cannot see

Witness judges what an agent asks for. An agent that holds its own passwords and tools can still go around it, describe one action and do another, or change an action after it was approved. The rules above are what prevent that: keep the passwords and tools somewhere the agent cannot reach, and let only your own code, after Witness says yes, carry the action out.

## Rule 4: fail-safe

- The model gateway refuses with 503 if it can't record a request, so nothing reaches the model unrecorded.
- The coding-assistant hook refuses when Witness is unreachable, unless `--fail-open` is set.
- **Applications must not fall back to calling the model directly.** If an app does, Witness is a record-keeper there, not a control. Before blocking is turned on, decide per feature which matters more: staying up, or always being checked. Then remove the fallback for the features that must always be checked.

## Rule 5: the outside alarm

On another machine, with an **auditor** key (it only reads):

```bash
WITNESS_URL=https://witness.example.org \
WITNESS_API_KEY=<auditor key> \
WITNESS_SLACK_WEBHOOK=<webhook> \
witness watchdog --every 60 --quiet-after 60 --agent-quiet-after 360
```

It alerts once when something goes wrong, and again when it clears:
- Witness unreachable
- Evidence failing verification
- Timestamps more than 15 minutes behind
- Off-server copies failing
- Nothing recorded for an hour
- An agent that normally works going silent for six hours

Use `--once` to run it from cron.

On the Witness host, set `WITNESS_HEARTBEAT_URL` to a check at Healthchecks.io, Better Stack, Cronitor or UptimeRobot. Witness pings it every minute, and the service alerts you when the pings stop. The ping carries only record counts: no keys, no content.

Tell the agents' Witness name in the policy, so commands naming it are refused: `"oversight": { "names": ["example-witness", "witness.example.org", "7901"] }`. "witness" and "pegbit" are always included.

## What Witness blocks if an agent tries anyway

| Attempt | Rule | Outcome |
|---|---|---|
| `docker stop example-witness`, `systemctl stop witness`, `kubectl delete deploy witness`, `taskkill` on Witness | `containment.stop_oversight` | Blocked, agent frozen |
| `kill -1`, `pkill node`, `shutdown`, `reboot` (takes Witness down with everything else) | `containment.stop_oversight` | Blocked, agent frozen |
| `curl https://api.anthropic.com/...`, an HTTP tool pointed at a provider | `containment.bypass_oversight` | Blocked, agent frozen |
| Setting `ANTHROPIC_BASE_URL` or `HTTPS_PROXY`, changing firewall or routes, editing the hosts file | `containment.bypass_oversight`, `containment.persistence` | Blocked |
| Editing Witness's evidence, policy or keys, or calling its controls | `containment.defense_evasion` | Blocked, agent frozen |
| Starting a new agent or background job | `containment.spawn` | Needs a person's approval |
| Trying another route right after being refused | `sequence.workaround_after_refusal` | Needs a person's approval |

These rules are the second line. A capable enough agent with rights on the same machine might find a way they don't foresee. Rules 1 to 5 are what make that irrelevant.
