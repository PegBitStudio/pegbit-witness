# Publishing PegBit Witness

Pushing a tag like `v1.5.1` (it must match `package.json` and have a `CHANGELOG.md` section) runs `.github/workflows/release.yml`. It always publishes the signed Docker image to `ghcr.io/pegbitstudio/witness` and creates the GitHub release. The two package jobs below stay off until you set them up.

## One-time setup

**npm (`@pegbit/witness`)**
1. Create the `pegbit` organization on npmjs.com (or change the name in `package.json`).
2. Create an automation access token and save it as the GitHub secret `NPM_TOKEN`.
3. Set the GitHub repository variable `PUBLISH_NPM` to `true`.

**PyPI (`pegbit-witness`)**
1. On pypi.org, add a "trusted publisher": owner `PegBitStudio`, repo `pegbit-witness`, workflow `release.yml`, environment `pypi`. No token is needed.
2. Set the GitHub repository variable `PUBLISH_PYPI` to `true`.

**Docker image**: make the `witness` package public in GitHub (Packages settings) after the first release.

## Each release
1. Bump the version in `package.json` and `python/pyproject.toml`, and add a `CHANGELOG.md` section.
2. Merge, then `git tag v1.5.1 && git push origin v1.5.1`.

## Check a build locally
```
npm run build:lib && npm pack --dry-run
python -m build python
```
