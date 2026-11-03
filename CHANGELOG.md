# Changelog

All notable changes to PegBit Witness. Versions follow [semantic versioning](https://semver.org):

- **Major** (2.0.0): an upgrade may need changes on your side. Read the notes first.
- **Minor** (1.2.0): new features, off until you switch them on. Safe to upgrade.
- **Patch** (1.1.1): fixes only.

Evidence, timestamp receipts, policy history and accounts always carry over between versions.

## [1.1.0] - 2026-11-03

### Added
- **Review & tune:** mark each flagged or blocked action as a real problem or a false alarm. The answers are sealed, Witness suggests rule changes from them, and a person applies the chosen ones as a new policy version.
- **Personal data:**
  - Spots emails, phones, cards, national IDs and bank account numbers.
  - Tools and places can be marked as holding personal data.
  - Each agent gets a written personal-data job, checked for whose data, how much, and where it goes.
  - A "Who touched my data?" lookup works on fingerprints only.
- **Sign in as yourself:**
  - Company login over OpenID Connect, with groups mapped to roles.
  - Named accounts with an authenticator-app code (`witness users`).
  - Shared keys can be switched off, keeping a sealed emergency key.
- **Genuine timestamp checks:** each RFC 3161 stamp's signature, timestamping certificate and chain to a trusted root are verified.
- **Receipt copies off the server:** S3 Object Lock, S3-compatible stores, or a write-once folder. Plus `witness verify --copies`.
- **Rogue-agent resistance:**
  - Attempts to stop, remove or go around Witness are blocked.
  - The gateway can hold the provider key.
  - Sequence rules and daily limits catch chains of actions and slow leaks.
  - Two-person approval for chosen actions.
- **Outside alarm:** `witness watchdog`, to run on another machine, plus a heartbeat to an uptime service.
- **Releases:**
  - Versioned, signed container images on GitHub's registry, with a software bill of materials.
  - `witness version`. The version is shown in the console and in `/api/status`.
- Docs: `SIGN_IN.md`, `SEPARATION.md`, `UPDATING.md` and the study guide.

### Changed
- `/api/status` adds `version`, `receiptCopies`, `lastEntryAt` and `agentsLastSeen`.
- Approval requests carry `needed` and `approvedBy`. `POST /api/approvals/:id` returns `done`, and 409 when the same person approves twice.
- `verifyAnchorReceipt` refuses DER timestamp tokens that aren't genuinely signed.

### Security
- Hardening from a full security check:
  - Refuses to listen on the network without an access key, or with one under 16 characters.
  - API-key guessing is throttled.
  - Internal errors are no longer shown to callers.
  - Input is validated.
  - `witness verify` checks the timestamp receipts.

## [1.0.0] - 2026-10-30

- First release: evidence chain, guard, watch-only mode, approvals, freezing, role keys, console, auditor PDF, model gateway, guard API and SDKs, coding-assistant hook, vendor import and public timestamp anchoring.
