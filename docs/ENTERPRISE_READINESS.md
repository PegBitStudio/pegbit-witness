# PegBit Witness: Enterprise readiness check

Checked 2 November 2026 on branch `feature/enterprise-expansion`. All results below come from tests run that day. None are estimates.

## Verdict

**Ready for a supervised pilot with one business unit. Not yet ready for a company-wide production rollout.**

The core works and holds up under attack: the guard, the evidence chain, access roles and the hosting setup. The gaps are the things large buyers' security and IT teams always ask for: single sign-on, independent checking of the timestamp signatures, running more than one copy, and the paperwork.

## What was tested

| Area | Result |
|---|---|
| Automated tests | 173 TypeScript and 11 Python tests pass. The type check is clean and now runs in CI. |
| Dependencies | `npm audit`: 0 known vulnerabilities |
| Live attack test on a running server | 39 of 39 checks pass (see below) |
| Evidence tampering | Every edit, deletion, reordering, cut-off ending and full re-seal was caught when the timestamp receipts are checked |
| Load | 500 simultaneous decisions all succeeded, and the chain still verified afterwards: about 120 decisions per second per workspace, each written to disk safely |

Live attack checks covered:

- **Keys:** a missing, wrong or truncated key is refused.
- **Roles:** agent keys can't read or sign in. Auditors can't change anything. Approvers can't change policy. People's keys can't act as agents.
- **Guard:** it blocks tools outside an agent's list, unknown agents, email to outside domains, prompt injection followed by a sensitive action, and secret-file reads.
- **Bad input:** malformed or oversized requests are refused, and so are path tricks.
- **Browser protection:** framing, MIME sniffing and cross-site requests are blocked. The session cookie is HttpOnly and SameSite=Strict, and it stops working after sign-out.
- **Brute force:** password-style sign-in guessing is throttled.
- **Reports:** the PDF report downloads.

## Fixed during this check

1. **PDF report crashed.** A request with no agent name was still written into the evidence, and the report then crashed on that entry. Such requests are now refused (400) and the report handles any gaps.
2. **Internal error details were shown to callers.** They are now logged on the server only.
3. **A policy change without a policy gave a 500 error.** It now gives a clear 400.
4. **API-key guessing wasn't throttled** (only console sign-in was). Now 30 wrong keys from one address lock it out for 10 minutes, and each attempt is logged.
5. **An oversized request could break the next request on the same connection.** The connection is now closed.
6. **Open by default on the network.** The server now refuses to listen beyond the local machine with no access key, or with a key shorter than 16 characters. `--no-auth` overrides this on purpose. The local Docker setup now requires a key.
7. **`witness verify` said "100% Unaltered" for a file that had been fully re-sealed or had its ending cut off.** It now checks the timestamp receipts (`anchors.jsonl` next to the file, or `--anchors`). Without receipts it says plainly what it can't rule out.
8. **The type check couldn't run.** The project config is fixed and a `npm run typecheck` step was added to CI.

## Gaps to close before company-wide rollout (most important first)

1. **Timestamp proof: fixed on 3 November 2026.**
   - Witness now fully checks each RFC 3161 stamp: the authority's signature, the signed attributes, the signing certificate (it must be issued for timestamping and valid at the stamp's time), and the chain to a trusted root. Real DigiCert stamps verify to "DigiCert Trusted Root G4", and forged or edited stamps are refused.
   - Each receipt can be copied, as it is made, to write-once storage off the server (S3 Object Lock in compliance mode, S3-compatible stores, or a WORM folder). `witness verify --copies` checks the evidence against those copies.
   - Remaining limits: certificate revocation isn't checked online, and the offline browser verifier still checks only that each stamp names the right root.
2. **Single sign-on: built, not yet tried with a real provider.** Company login over OpenID Connect (groups become roles) and named accounts with authenticator-app codes are in place, and shared keys can be switched off (see [SIGN_IN.md](SIGN_IN.md)). Tested against a stand-in provider only. Still to do: a check with a real Okta or Entra tenant, and SAML if a buyer requires it.
3. **One copy per workspace.** Evidence is a local file with one writer. There is no automatic failover. Sessions live in memory, so a restart signs everyone out. Needs a documented backup, restore and failover plan, or a shared database store.
4. **Throughput.** About 120 decisions per second per workspace, because each one is saved to disk before replying. That is enough for a pilot. Busier deployments need batched writes or more workspaces.
5. **Watching the system in production.** There's a health check but no metrics endpoint (for Prometheus or Datadog) and no log-rotation guidance.
6. **Paperwork buyers ask for.** No SECURITY.md (how to report a vulnerability), LICENSE file, CHANGELOG, software bill of materials (SBOM), data-retention policy, or disaster-recovery document. Expect a security questionnaire (SIG or CAIQ) and a request for a penetration test or SOC 2 report.
7. **Packaging.** `package.json` points `main` at `dist/index.js`, but `dist/` holds the website. The npm package can't be used as a library until that is fixed.
8. **Encryption at rest** relies on the host's disk encryption. Say so in the hosting guide.
