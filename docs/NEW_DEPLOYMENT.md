# Setting up a new deployment

## Before you start: the `witness` command

You only need Docker. Run this once in your terminal, then use `witness ...` from the folder you are working in:

```bash
alias witness='docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work --entrypoint node ghcr.io/pegbitstudio/witness:1.6.1 --experimental-strip-types /app/src/cli.ts'
```

The image is public, so there is no account or token to ask for.

## Write the deployment

One command writes a deployment that follows the rules we learned the hard way: live and staging side by side, a different key for each role, the gateway holding the AI provider key, an alert and a silence limit, ports bound to the machine, and a policy that **watches first and blocks nothing**.

```bash
witness init acme-bank --industry finance --domain acme.org --out ./acme-bank-witness --generate-env
```

It refuses to write into a folder that already has files in it. `--generate-env` also writes a `.env` with fresh random keys (permissions 600). That file belongs on your server only: never commit it, never send it. Without `--generate-env` you get `.env.example` with every setting and no values.

Then follow the numbered steps in the generated `README.md`. In short: pull the image, copy and fill `.env`, run `witness check` on staging and live, add the Caddy entries, start **staging**, sign in, invite people, point **one** staging app at it, get approval, start live, set the outside alarm, and connect the live apps **last**.

## Starters

`witness init --list` shows them. Each is a starting point, not a finished policy or a compliance mapping: watch mode, no agents, no decoys, with notes on what to change first.

| Starter | For |
|---|---|
| `model-only` (default) | Apps that only call a model, no tools. The value is the sealed record of every call, who made it, and call limits. |
| `customer-support` | Lookups, tickets, replies, refunds. |
| `content-moderation` | Screening posts and comments. |
| `finance` | Account lookups, drafts, payments. |
| `healthcare` | Guidance and patient records. Not clinical or legal advice. |
| `education` | Course materials and student records. |
| `community` | Faith, charity and community organisations: member, donor and prayer-request content. |

Replace the example tool names with your own, then stay in watch mode for about a week, read **What would have happened** in the console, and only then switch to enforce.

## The names, in one place

| Name | What it is | Where it appears |
|---|---|---|
| Organisation (`tenantId`) | Your organisation. **Cannot change** once evidence exists. | Policy, every entry |
| Workspace (`id`) | One separate evidence chain and its keys. Live and staging are separate workspaces. | `workspaces.*.json`, API `?workspace=` |
| Feature (`x-system-id`) | One AI feature inside an app. The app sends its name on every call. | Console **Feature** column and filter, `modelLimits` |
| Agent | Who is calling, from the agent key's name. | Console, policy `agents` |
| Role keys | `agent` (the apps), `auditor`, `approver`, `operator`, plus the admin key for emergencies. | `.env` |

Health address: `GET /api/health` on the console port answers `ok` without a key. Use it for the outside alarm.

## Telling each feature apart, and limiting it

Have every feature send its name:

```
x-system-id: support-summaries
```

The console then shows a **By feature** table (calls in the last 24 hours, failures, calls over their limit, average reply time) and a Feature column and filter. Limit how often a feature may call the model in the policy:

```json
"modelLimits": {
  "support-summaries": { "perMinute": 30, "perDay": 2000 },
  "*": { "perDay": 500 }
}
```

`*` covers every feature not listed, each counted on its own. These count **calls only**: Witness does not read tokens or cost from the provider's answers, so a huge call counts the same as a tiny one. In **watch** mode a call over its limit goes through and is sealed as "would have been refused"; in **enforce** mode it gets `429` with `x-witness-source: gateway`, a `Retry-After` header, and the refusal is sealed. Counts survive a restart: they are rebuilt from the last 24 hours of evidence.

## One row per call

A model call is sealed as two entries (the request, before it leaves, and the reply) and a retry with the same trace id adds two more. The console's **One row per call** switch (on by default) shows these as one row, with the number of attempts. Switch it off to see every entry. **Nothing is removed from the evidence either way.** Send `x-trace-id` from the app (and reuse it when retrying) to have retries grouped.

## Telling the app owners about a change

Before any change that the apps can notice (a new address, port, key, workspace, or who holds the provider key), write the notice and send it first:

```bash
witness upgrade-notice --old old/workspaces.live.json --new new/workspaces.live.json \
  --old-env old/.env --new-env new/.env \
  --old-address https://witness.old.example:8443 --new-address https://witness.new.example:8443 \
  --when "Saturday 06:00 UTC" --out change-notice.md
```

It lists what changes and what each app must do about it. Key values are compared but never printed. Get a written answer from every app owner, do the change in staging first, and keep the old volumes and backups for at least 30 days.
