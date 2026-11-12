# Witness for Global Prayer Altar: setup files

Two services on one server: **live** and **staging**. Staging runs a new version first; live moves after staging looks good.
Full plain-English steps: `docs/PegBit_Witness_Production_Deployment_Runbook.md`. Updates: `docs/UPDATING.md`.

## Before you start

1. A read token for the image (PegBit gives you one): `docker login ghcr.io`
2. Check the image is really ours (once per version):
   `cosign verify ghcr.io/pegbitstudio/witness:1.1.0 --certificate-identity-regexp "https://github.com/PegBitStudio/witness/" --certificate-oidc-issuer https://token.actions.githubusercontent.com`
3. Two web addresses pointing at the server (live and staging).

## Steps

1. Copy this folder to the server.
2. `cp .env.example .env`, then `chmod 600 .env`. Fill every empty line. Make keys with `openssl rand -hex 32`. Use a different key on each line.
3. Add `Caddyfile.snippet` to the server's Caddyfile (change the two addresses) and reload Caddy.
4. Start staging first: `docker compose up -d witness-staging`
5. Check it: `curl -s http://127.0.0.1:7904/api/health` (should answer ok).
6. Start live: `docker compose up -d witness-live`, then check `http://127.0.0.1:7901/api/health`.
7. Open the console at your live address. Sign in with the **auditor** key to look; keep the admin key as the emergency key.
8. Point the apps at the gateway (`https://<live address>:8443`) and give them **only the agent key**.

## Things already decided here

- Starts in **watch** mode: records everything, blocks nothing. Switch to `enforce` after a watch week.
- The policy has the starter tool list and no agents yet. Add your agents in `policy.live.json` and `policy.staging.json`, then restart.
- `tenantId` is `gpaltar`. It cannot change after the first start.
- The real AI key lives only in `.env`. The apps never see it.
- Ports are bound to the server itself. Only Caddy faces the internet.

## Updating

Change `WITNESS_STAGING_VERSION`, run `docker compose up -d witness-staging`, check, then do the same for live. Roll back by putting the old version back.
