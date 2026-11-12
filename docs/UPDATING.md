# Updating PegBit Witness

> **Status (November 2026):** version 1.1.0 is published as `ghcr.io/pegbitstudio/witness:1.1.0`. The image is **private** until you make it public or give a customer access (see the end of "Making a release"). The Python and TypeScript packages are not on public registries.

Witness is delivered as **versioned, signed container images**. Every server runs the same image, built once and tested by PegBit. Nobody builds Witness on a production server.

```
ghcr.io/pegbitstudio/witness:1.1.0     a specific release (use this)
ghcr.io/pegbitstudio/witness:1.1       the newest 1.1.x fix
ghcr.io/pegbitstudio/witness:latest    the newest release (trials only)
```

## What the version number means

| Change | Example | Meaning |
|---|---|---|
| Patch | 1.1.0 → 1.1.1 | Fixes only. Safe to apply. |
| Minor | 1.1 → 1.2 | New features, switched off until you turn them on. Safe to apply. |
| Major | 1.x → 2.0 | May need changes on your side. Read the release notes first. |

What changed in each version is in [CHANGELOG.md](../CHANGELOG.md) and on the GitHub release page.

**Always carried over:** evidence, timestamp receipts, policy history, frozen agents and named accounts. They live on the data volume, not in the image.

> **The policy file is read only on the first start.** After that, Witness keeps its own policy history and ignores the file. To change a running policy, use `PUT /api/policy` (or the console), which also records who changed it and why. The server warns at start-up if the file and the active policy differ.

## Before you update

1. **Read the release notes** for every version between yours and the new one.
2. **Back up the data volume.** Evidence is add-only, so an incremental copy is enough.
3. **Check the image is genuine.** It's signed by PegBit's release workflow:

```bash
cosign verify ghcr.io/pegbitstudio/witness:1.1.0 \
  --certificate-identity-regexp '^https://github.com/PegBitStudio/pegbit-witness/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

An image that fails this check didn't come from PegBit's release process. Don't deploy it.

## Update: staging first, then production

```bash
# 1. In the staging folder: set the new version in .env
WITNESS_VERSION=1.2.0
# 2. Download and restart
docker compose pull && docker compose up -d
# 3. Check
docker compose exec witness node --experimental-strip-types src/cli.ts version
```

Then, in the console:
- The sidebar shows the new version.
- **Evidence & integrity → Verify now** says "Evidence intact".
- Agents are still being recorded.

Leave staging on the new version for a few days. Then do the same in production.

**The restart takes a few seconds.** Agents set up fail-safe are refused during that time and retry. Any app that falls back to calling the AI directly sends those requests unrecorded, so update at a quiet time.

## Roll back

Set the previous version and do the same:

```bash
WITNESS_VERSION=1.1.0
docker compose pull && docker compose up -d
```

Records written by the newer version stay valid and verifiable; minor and patch versions never change the evidence format. Before a major version, the release notes say whether rolling back is possible.

## Kubernetes

Change the image tag in `deploy/k8s/deployment.yaml` (never `latest` in production) and apply it. The single-replica `Recreate` strategy stops the old copy before the new one starts, so there is always just one writer for the evidence.

## Automatic updates (optional)

- **Staging** can follow `:1.1` (newest fixes) with an updater such as Watchtower.
- **Production** should change version only on purpose, after staging, with the change recorded in your own change log.

## Making a release (PegBit)

1. Update `version` in `package.json`, and add a section for it at the top of `CHANGELOG.md`.
2. Merge to main.
3. Tag the commit and push the tag:

```bash
git tag v1.2.0 && git push origin v1.2.0
```

The **Release** workflow then:
- Checks the tag, version and change log agree.
- Runs the type check and every test.
- Builds the image for Intel/AMD and ARM, with a software bill of materials and build provenance.
- Publishes it to `ghcr.io/pegbitstudio/witness`.
- Signs it with Sigstore.
- Creates the GitHub release from the change log.

Pre-release versions (`1.2.0-rc.1`) are never tagged `latest`.

**Never move or re-use a release tag.** If the Release workflow fails after it has pushed the image (for example at the signing step), do not move the tag to a fixed commit. Fix the problem, then release the next patch version (`v1.1.1`). Then, in the package settings on GitHub, delete the version of the image the failed run left behind, because it was never signed.

**After a release, check three things:**
1. The run is green: `gh run list --workflow=release.yml --limit 1`.
2. The signature verifies, with the `cosign verify` command under "Before you update".
3. Who can pull the image is what you intend: GitHub, then your profile or organisation, then Packages, then `witness`, then Package settings. A new package is private by default.

The first time, make the `witness` package on GitHub's registry visible to the customers who need it. Use package settings to make it public, or grant access to their accounts.

The Release workflow publishes only the container image. It does not publish the Python SDK to PyPI or the TypeScript package to npm (neither exists on those registries yet). Publish them separately when you are ready, or give pilot customers the repository.

## Global Prayer Altar: moving to this

GPA currently builds Witness from a copy of the code on its voice server, and runs live and staging in **one container**. That means staging can't run a new version first. To move to the standard setup:

1. Replace `build:` with `image: ghcr.io/pegbitstudio/witness:${WITNESS_VERSION}` and add `WITNESS_VERSION=1.1.0` to the server's `.env`. Remove the copied `src` folder.
2. Split it into two services, each with its own workspaces file listing one workspace. Both use the same data volume, each writing to its own folder:

```yaml
services:
  witness-live:
    image: ghcr.io/pegbitstudio/witness:${WITNESS_LIVE_VERSION}
    command: ["--config", "/etc/witness/workspaces.json", "--port", "3001", "--secure-cookies", "--trust-proxy"]
    volumes: [witness-evidence:/data/witness, ./workspaces.live.json:/etc/witness/workspaces.json:ro, ./policy.json:/etc/witness/policy.json:ro]
    ports: ["127.0.0.1:7901:3001", "127.0.0.1:7902:8081"]
  witness-staging:
    image: ghcr.io/pegbitstudio/witness:${WITNESS_STAGING_VERSION}
    command: ["--config", "/etc/witness/workspaces.json", "--port", "3001", "--secure-cookies", "--trust-proxy"]
    volumes: [witness-evidence:/data/witness, ./workspaces.staging.json:/etc/witness/workspaces.json:ro, ./policy.json:/etc/witness/policy.json:ro]
    ports: ["127.0.0.1:7904:3001", "127.0.0.1:7903:8082"]
```

3. Keep the existing hardening on both services: `read_only`, `tmpfs`, `no-new-privileges`, and the memory and CPU limits.
4. Point the staging console address in Caddy at the new staging port.
