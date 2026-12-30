# Changelog

All notable changes to PegBit Witness. Versions follow [semantic versioning](https://semver.org):

- **Major** (2.0.0): an upgrade may need changes on your side. Read the notes first.
- **Minor** (1.2.0): new features, off until you switch them on. Safe to upgrade.
- **Patch** (1.1.1): fixes only.

Evidence, timestamp receipts, policy history and accounts always carry over between versions.

## [Unreleased]

## [1.8.0] - 2026-12-30

**Upgrading from 1.7.x:** nothing to change. If you use strong protection, a person is now asked before an agent saves over or deletes a log. Agents that ask for many records at the same moment may now reach limits they used to slip past. If you wrote your own agent program, give your model the new `notice` when a call is refused, not the reasons.

### Added
- **Approved commands** (`allowedCommands` on an agent). The agent runs only the commands you list; any other waits for a person. `*` stands for one ordinary argument, as in `tail -n 20 logs/*`. Off until you set it. Do not list a command that runs a file the agent can change.

### Fixed
- **Calls made at the same moment.** An agent asking for many records at once could get past its personal-data and daily sending limits, because each call was counted only after it was approved.
- **Logs wiped with a file tool.** Emptying a log by command was marked as risky, but saving over it or deleting it with a file tool was not. Now both are, and with strong protection a person is asked. Tools that only add to the end are left alone. Logs are recognised by name (`.log`, a `logs` folder, `audit-log` and similar); add any others to `protectedResources` as `important`.
- **A refusal could be mistaken for an attack.** Agent programs that repeated Witness's reasons back to their model could set off the attack detector and get the agent frozen. A refused call now comes with a `notice`: fixed wording, safe to give the model as it is.

## [1.7.0] - 2026-12-29

**Upgrading from 1.6.x:** Witness now catches things that slipped through before (see Fixed), so expect some new refusals and alerts. If an agent rightly sends to several places, list each domain in its `allowedDestinations`. Strong protection and tying keys to agent names are off until you set them.

### Fixed
- **Every recipient is checked.** Only the last address in a message used to be compared with `allowedDestinations`, and lists of addresses were not compared at all. Now every address is: several in one line, lists, address objects, and `cc` and `bcc`. Anything Witness cannot read as an address is held for a person.
- **Approved addresses inside a web link** (`https://elsewhere.example/?x=@approved.example`) no longer make the link look approved.
- **Password files opened by command.** `cat .env` is now refused like opening the file directly, unless the agent has `mayReadSecrets`.
- **Disguised commands.** Names hidden with wildcards, quotes, variables or base64 are read the way a shell would, so protected files stay protected. This covers the common tricks, not every possible one.

### Added
- **Risky actions are marked.** Mass deletion, encrypting files, running a downloaded program, uploads by command, clearing logs, opening a system to everyone, changing access, sharing publicly, and private text inside a web address. They are flagged on the record and raise an alert.
- **Strong protection** (`"protection": "strong"` in the policy). A person must approve risky actions and payments. Witness also stops taking an agent's word that what it read is trusted, remembers an attack across sessions for an hour, and scans what users paste in. New policies from `witness init` and the hosting template start with it.
- **Important files.** `protectedResources` accepts `"kind": "important"`: a person must approve changing or sending them.
- **Agent keys tied to agent names.** Agents that share a key can use each other's names, so a frozen agent could carry on as another. List the names a key may use (`"agents": ["office-bot"]` on a key in `workspaces.json`, or `name[office-bot|ops-*]:key` in `WITNESS_AGENT_KEYS`). Any other name is refused on both gateways, sealed against the key that asked, and raises an alert. `witness check` points out keys with no names listed.

## [1.6.1] - 2026-12-23

**Upgrading from 1.6.0:** nothing to change. Only setup instructions and packaging changed.

### Fixed
- **`witness init` setup guide.** It told people to sign in to the image registry with a token. The image is public, so no account or token is needed.
- **`witness init` run from the container image** now includes `update-witness.sh`, which its guide refers to.
- **The `witness` command.** The guides now show how to run it with only Docker installed.
- **Update help in the console** and the production runbook no longer mention files or access that PegBit hands out.

## [1.6.0] - 2026-12-23

**Upgrading from 1.5.x:** nothing to change. Evidence, policies, accounts and settings carry over.

### Changed
- **Open source.** PegBit Witness is now released under the Apache License 2.0. Versions up to 1.5.1 were published under an earlier evaluation licence.
- **Wording.** The console, reports, command line and guides are written for anyone running Witness themselves.

### Added
- **Security page and checklist.** What Witness stops, what it does not, and how to set it up safely: https://witness.pegbitstudio.com/security/
- **Package builds.** The TypeScript package now compiles to `lib/`, ready for npm.
- **Licence files in the container image** (`LICENSE` and `NOTICE`).

### Fixed
- **File watcher recorded some changes twice.** When two checks of the same file overlapped, one change could be sealed as two records. Checks now run one at a time.

## [1.5.1] - 2026-12-06

### Changed
- **Console visual theme.** The console now shares the landing page's warm charcoal, copper and sage palette, with matching display typography and updated sign-in branding.

## [1.5.0] - 2026-12-06

### Added
- **Provider error diagnosis in Activity.** Model and proxy failures retain safe HTTP status, error type/code/field and provider request ID. The console explains common error classes without recording prompts or response bodies; bounded parsing also handles compressed provider errors.
- **Provider error spike alerts.** Workspaces alert after five matching provider errors in five minutes by default, with a 15-minute cooldown. `providerErrorAlerts` makes the threshold, window and cooldown configurable or can disable these alerts.
- **Direct-provider fallback reports.** Agent keys can submit a narrow `/api/provider-fallback` report after a gateway refusal. Witness seals the report and labels it as application-reported because the direct provider call is outside its view.
- **Activity interaction and failure summaries.** Retries link to their sealed request/response entries; Activity groups repeated provider errors and fallback reports so operators can filter to the evidence.
- **`witness init <name>`** writes a whole deployment folder: live and staging services with their own volumes, a different key per role, the gateway holding the provider key, an alert and silence limit, ports bound to the machine, a Caddy snippet, a starter policy in watch mode, and a README with the order to do things in. It never overwrites a folder that has files in it; `--generate-env` writes a `.env` with fresh random keys. See `docs/NEW_CUSTOMER.md`.
- **Starter policies by industry** (`witness init --industry …`, `witness init --list`): model-only, customer-support, content-moderation, finance, healthcare, education, community. Starting points that watch first, not compliance mappings.
- **`witness upgrade-notice`** compares old and new settings and writes the change notice for the owners of the apps (address, port, workspace, key and provider-key changes, with what each app must do). Key values are compared, never printed.
- **Features are first-class in the console.** A Feature column and filter (from the `x-system-id` an app sends), a **By feature** table (calls in 24 hours, failures, over-limit, average reply, limit), and **One row per call**: a request, its reply and retries with the same trace id show as one row (nothing is removed from the evidence; switch off to see every entry).
- **Per-feature call limits** (`modelLimits` in the policy, per minute and per day, covering all other features by default) for apps that only call a model. Watch mode seals "would have been refused" and lets the call through; enforce mode answers `429` with `x-witness-source: gateway` and `Retry-After`. Counts calls only, not tokens or cost, and are rebuilt from the last 24 hours of evidence after a restart.
- `witness check --container-paths` for settings files that describe paths inside a container.
- **Silence alert.** `WITNESS_SILENCE_ALERT=60@23-6,360` (or `silenceAlert` per workspace) tells people when records from your apps stop arriving (60 minutes between 23:00 and 06:00 UTC, 360 otherwise), and again when they resume. It exists because an app that goes around Witness, for example by falling back to calling the AI directly, is otherwise invisible. The console shows a banner, and `/api/status` has a `silence` section.
- **Email alerts** (`WITNESS_ALERT_EMAIL`, using the same mail settings as invitations), for the server and for `witness watchdog`.
- **The AI provider key held by the gateway is checked.** At start-up (Anthropic keys start with `sk-ant-`, OpenAI with `sk-`; the key is never printed), shortly after against the provider's free model list, and on live calls. A wrong or refused key now produces a log warning, an alert (at most once an hour), a console banner and a `providerKey` section in `/api/status`.
- **`x-witness-source` header on every gateway answer:** `gateway` when Witness itself refused or failed, `provider` when the AI provider answered. An app that falls back around the gateway should do so only on `gateway` answers, so a provider's own 401 (a wrong key) is no longer mistaken for a gateway refusal.
- **`witness check`:** tests a setup before starting it and lists every problem at once (keys, policy, organisation mismatch, provider key, silence setting, email, writable folders, ports, misspelled settings). See `docs/MONITORING.md`.
- **`witness anchor` now writes real timestamp receipts.** It adds chained receipts to `anchors.jsonl` beside the evidence file, using a public time authority (DigiCert by default, `--tsa <url>` to change), in the same format the server uses. It refuses to timestamp a chain that is already broken or to add to receipts that do not match, and it never quietly falls back to a development timestamp (`--offline` is the only way to get one, and it says so). Before, the command used a development timestamp and wrote nothing.
- **`witness watch --anchor-every <minutes>`:** the workstation sentinel timestamps its evidence while it runs, and once more when stopped, so a long run does not end un-timestamped.
- **A repeatable tamper and crash bench** (`npm run bench`, `bench/`): crash in the middle of a write (SIGKILL), truncation, re-ordering, editing, a re-sealed forgery, a forked copy and a partial host compromise, run 10 or more times each, results in a JSON file with failures included, and the damage that cannot be seen from the files listed as limits instead of passes.
- **Evidence bundles.** The evidence and its timestamp receipts in ONE file, so they cannot be separated on the way to an auditor. The console's **Export evidence** now downloads a bundle of the **whole** chain (it used to give two files holding only the entries the page had loaded), and the export is sealed in the evidence. Also `witness export-bundle` and `GET /api/export/bundle`. See `docs/EVIDENCE_EXPORT.md`.
- **`witness research-export`:** counts, event types and the verification result for a real chain, with no file names, paths, agent, tool, subject or model names, summaries, content hashes or times of day. Exits with an error if the chain does not verify.
- Recent sign-ins and changes on the People page now also show who exported evidence.
- Wording: "immutable" and "tamper-proof" replaced by "tamper-evident" in the Terms page and in sales and partner material; "non-repudiation" removed from the executive one-pager.

### Changed
- **`witness verify` no longer says "intact" without timestamp receipts.** Missing receipts now fail with exit code 3 and a plain explanation, instead of a warning. To check the chain alone, pass `--chain-only` (it says it proves less). **If a script runs `witness verify` on files that have no `anchors.jsonl`, add `--chain-only` or the receipts.**
- `witness verify` now fails with a plain message when the timestamp receipts cover entries beyond the end of the evidence file (a cut-off ending), and can verify a bundle.

## [1.4.0] - 2026-11-13

**Upgrading from 1.3.0:** nothing to change. The update notice is off until you set `WITNESS_UPDATE_CHECK=1`. Evidence, receipts, policy history and accounts carry over.

### Added
- **Update notice in the console (optional, off by default).** With `WITNESS_UPDATE_CHECK=1`, operators and administrators see a banner when a newer version exists, with what changed and how to update, and an **Updates** card with **Check now**. It only reads a public release list (about twice a day), sends nothing about your organisation, and installs nothing.
- **`deploy/update-witness.sh`, an update helper.** One command downloads the new version, checks PegBit's signature, backs up the evidence, changes the version, restarts, checks health and goes back by itself if anything is wrong. It writes `update-log.txt`. See `docs/UPDATING.md`.
- A public release list (`/releases.json`) built from this changelog when the website is built.

## [1.3.0] - 2026-11-12

**Upgrading from 1.2.0:** nothing to change. Everyone signs in once more after the update, because the sign-in cookie changed (see Fixed). After that, an update no longer signs people out. Evidence, receipts, policy history and accounts carry over.

### Added
- **My account page.** Every person can change their own password, set their authenticator app up again, and sign out everywhere. Each is sealed in the evidence.
- **QR code for the authenticator app.** Setting up two-step sign-in is now done by scanning a QR code. A setup key is still there for anyone who cannot scan.
- **Invite several people at once.** Type or paste a list of emails, pick a role, and everyone is invited. Emails go out automatically when email sending is set up, and any link that could not be emailed is shown to copy.
- **Send test email** on the People page, so email settings can be checked. If an invitation email fails, the reason is shown and the link is still available.
- **Recent sign-ins and changes** on the People page.
- **Logins survive an update or restart.** Signed-in people are remembered (only a hash of each cookie is saved, in `sessions.json` beside the accounts file). Shared-key sign-ins are not remembered, so rotating a key still ends them.
- The API also accepts the `x-witness-key` header, the same one the model gateway uses.
- The browser tab now says "PegBit Witness", the page and the organisation.
- Settings for common mail services (Zoho, Google, Microsoft 365, Amazon SES) in `docs/PEOPLE.md`.

### Changed
- **You stay signed in while you use the console.** The 8-hour limit now counts from your last activity instead of from sign-in. A hard limit of 24 hours in total still makes everyone sign in again. Shared access-key sessions are unchanged (12 hours).
- Records now say which half of a model call they are: `Request: ...` and `Response: ...` (and `Request and response: ...` for streamed calls). One call is two records with the same trace id, and that was confusing.

### Fixed
- **A clear message when accounts cannot be saved.** If the accounts file location is not writable, Witness now warns at start-up and says what to fix when someone is invited, instead of "Internal error".
- **Signing in to one Witness no longer signs you out of another on the same address.** Browsers share cookies between ports on one address, so signing in to staging (for example `:8448`) used to sign you out of live (`:8445`) and the other way round, which looked like the console timing out. Each deployment now has its own sign-in cookie. Everyone signs in once more after this update.

## [1.2.0] - 2026-11-12

**Upgrading from 1.1.0:** nothing to change if you already mount your own policy. Two things to know: a missing policy file now stops the server instead of falling back to a demo (see Changed), and people can now sign in with their own accounts (see Added). Evidence, receipts, policy history and accounts carry over.

### Changed
- **No demo policy by default.** The image no longer puts the demo policy (a fictional bank) at `/etc/witness/policy.json`. Without a mounted policy the server stops with a plain message. To try Witness with the demo policy, set `WITNESS_TRIAL_POLICY=1` (the one-command `deploy/docker-compose.yml` does this for trials; remove it for real use). **If you relied on the baked-in demo policy, mount your own.**

### Added
- **People: each person gets their own sign-in.** An administrator invites someone by email from the new People screen; they open a one-time link, choose their own password and set up an authenticator app. Works with any email address, with or without email sending. See `docs/PEOPLE.md`.
- Password reset links, switching an account off, changing roles and removing people, all from the console. Workspace operators manage people in their own workspace only.
- Every invitation, role change, reset and removal is sealed in the evidence.
- Optional email sending for invitation and reset links (`WITNESS_SMTP_URL`, `WITNESS_MAIL_FROM`), and "Forgot your password?" when it is set.
- A new sign-in page.
- Named accounts are now on by default wherever access keys are in use; the accounts file is kept beside the evidence.
- The server now warns at start-up when the policy file differs from the active policy (the file is not read again after the first start), and `/api/status` reports `policyFileIgnored`. Change the policy through `PUT /api/policy` or the console.

## [1.1.0] - 2026-11-11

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
- **Console:** one console with a merged activity timeline and a column picker. On the built-in sample evidence it also has a "Simulate Rogue Breakout" button.
- **Offline verifier:** opens the console's evidence export (`.jsonl`) directly, and `apps/auditor-verifier` is now one self-contained file that works with no network.
- **Hosted starter policy** (`deploy/hosting/policy.default.json`): enforcing, no agents registered, no shared decoy values. It replaces the demo bank policy in the hosted setup.
- **Production runbook** rewritten in plain English to match how Witness is really deployed: `docs/PegBit_Witness_Production_Deployment_Runbook.md`.
- **Licence:** `LICENSE.md` (originally an Enterprise Evaluation licence, since replaced by Apache-2.0) and a terms page on the website.

### Changed
- `/api/status` adds `version`, `receiptCopies`, `lastEntryAt` and `agentsLastSeen`.
- Approval requests carry `needed` and `approvedBy`. `POST /api/approvals/:id` returns `done`, and 409 when the same person approves twice.
- `verifyAnchorReceipt` refuses DER timestamp tokens that aren't genuinely signed.
- **Hosted setup:** log rotation for the Witness container, and optional settings for the outside heartbeat and write-once receipt copies in the compose file and `.env.example`.
- **Headers:** a content security policy and two-year HSTS on the public site and in the hosted `Caddyfile`.
- **Docs and website:** removed claims the product cannot prove (compliance mappings, test counts, "immutable", invented sample names), and said plainly that Witness is in pilot.

### Fixed
- **`witness watchdog --once` never reported an unreachable Witness.** It needed two failed checks in a row, but a single run only makes one, so it always said "All checks passed". One failed check now raises the alert.
- **`witness serve` found no console** when started without `--dashboard`. It now looks for `dist/console/index.html`.
- **The evidence report showed invented content:** a default signatory name, a hardware-module claim, a "PASS 100%" badge even for a broken chain, and every framework marked "MAPPED". Fields that are not supplied now say "Not provided", and the verdict follows the real result.
- **The server's verify check** now reads the evidence from disk.
- **`workspaces.json`** honours `forcePolicyFromConfig`.
- **Release workflow:** signing failed because the image name had capital letters. The name is now lowercase.

### Security
- Hardening from a full security check:
  - Refuses to listen on the network without an access key, or with one under 16 characters.
  - API-key guessing is throttled.
  - Internal errors are no longer shown to callers.
  - Input is validated.
  - `witness verify` checks the timestamp receipts.

## [1.0.0] - 2026-10-30

- First release: evidence chain, guard, watch-only mode, approvals, freezing, role keys, console, auditor PDF, model gateway, guard API and SDKs, coding-assistant hook, vendor import and public timestamp anchoring.
