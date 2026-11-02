# Cloud marketplace listing — draft materials

Ready-to-paste text and checklists for listing PegBit Witness on AWS
Marketplace and Microsoft Azure Marketplace. Creating the seller accounts,
tax and banking details, and submitting the listing must be done by PegBit
Studio; nothing here does that.

## Listing text

**Product name:** PegBit Witness

**Short description (≤ 200 characters):**
Tamper-evident evidence and live guard rails for enterprise AI agents. Every
action is recorded, checked against policy, and provable to auditors.

**Long description:**

PegBit Witness sits between your AI agents and the tools and models they use.
It records every action in a tamper-evident evidence chain, where any edit
is detectable, timestamps it with a public authority, and checks each action
against your policy before it runs.

- **Stops attacks hidden in content.** It detects prompt injection in
  documents, web pages and tool output, then blocks sensitive actions in any
  session that has read hostile content, even when the attack is worded in a
  new way.
- **Contains rogue agents.** Kill switch, freeze, human approvals, decoy
  credentials, and blocks on agents that try to rewrite their own rules or
  their audit trail.
- **Evidence auditors accept.** Hash-chained records, RFC 3161 timestamps, an
  offline verifier, and a one-click PDF report for auditors.
- **Works with what you run.** OpenAI, Anthropic and Gemini APIs; Claude Code,
  Gemini CLI and Kiro hooks; Python and TypeScript SDKs; and imports of audit
  exports from other AI products.
- **Runs in your account.** Your data never leaves your environment unless
  you turn on the optional AI second opinion.

**Categories:** Security → Application security; Machine Learning → AI governance.

**Search keywords:** AI governance, prompt injection, AI audit, agent security,
EU AI Act, LLM firewall, AI compliance.

**Highlights (three bullets):**
1. Blocks prompt-injection attacks before an agent can act on them.
2. Tamper-evident, publicly timestamped evidence of every AI action.
3. Deploys in one command inside your own cloud account.

## Offer structure (to be decided)

| Tier | Suggested shape | Notes |
| --- | --- | --- |
| Pilot | Free 30 days, one workspace | Private offer to design partners |
| Team | Annual contract, up to N agents | Marketplace "contract" pricing |
| Enterprise | Private offer | Negotiated; supports cloud-commit drawdown |

Pricing numbers are a business decision and are deliberately left blank.

## Technical package

| Marketplace | Delivery | What we hand over |
| --- | --- | --- |
| AWS | Container (ECS/EKS) | Image from `deploy/Dockerfile` pushed to the marketplace ECR repo; Helm or task definition based on `deploy/k8s/deployment.yaml` |
| Azure | Kubernetes app or Azure Container Apps | Same image in the partner ACR; ARM/Bicep template wrapping the same settings |

Image facts for the listing questionnaire:

- Base `node:24-alpine`, runs as a non-root user, no build tools in the image.
- Ports: 3001 (console and API) and 8080 (model gateway); all data on `/data/witness`.
- Health check: `GET /api/health`.
- No outbound calls except the customer's chosen model provider, the public
  timestamp authority (DigiCert), configured alert destinations and, only if
  enabled, Anthropic for the AI second opinion.
- No telemetry is sent to PegBit.

## Security questionnaire — first answers

| Question | Answer |
| --- | --- |
| Where is customer data stored? | In the customer's own account, on the volume they attach. |
| Is data encrypted at rest? | It uses the encryption of the customer's volume (EBS / Azure Disk encryption). |
| Is data encrypted in transit? | TLS at the customer's load balancer or the bundled Caddy proxy. |
| Authentication | API keys per workspace and an admin key; console sessions use HttpOnly, SameSite=Strict cookies; sign-in attempts are throttled. |
| Audit logging | Every action, policy change and operator action is sealed into the evidence chain. |
| Vulnerability management | Dependencies are kept to a minimum: one runtime dependency (the Anthropic SDK, loaded only when used). |
| SOC 2 / ISO 27001 | Not yet. Planned; be explicit about this in every conversation. |
| Penetration test | Internal security review done; independent test planned. |

## Checklist before submitting

- [ ] Seller registration (AWS Marketplace Management Portal / Microsoft Partner Center).
- [ ] Tax and banking forms.
- [ ] End-user licence agreement (or the marketplace's standard contract).
- [ ] Support email and page, with response times.
- [ ] Logo (at least 120×120 PNG) and 3–5 screenshots of the console.
- [ ] Privacy policy URL.
- [ ] A container image scanned clean by the marketplace's scanner.
- [ ] A short "getting started" page: link to `docs/HOSTING.md`.
