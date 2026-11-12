# Signing in as yourself

> **Easiest way to add people:** open **People** in the console and invite them by email. They choose their own password and set up an authenticator app. See [PEOPLE.md](PEOPLE.md). The `witness users` commands below still work.

People can sign in to the Witness console in three ways. Turn on one or both of the first two, move everyone across, then switch off shared keys.

| Way | For | MFA |
|---|---|---|
| **Company login** (OpenID Connect) | Organisations with Okta, Microsoft Entra ID, Google Workspace, Ping, OneLogin, JumpCloud, Auth0, Keycloak and others | The company's own |
| **Named accounts** | Organisations with no company login service | A six-digit code from Google or Microsoft Authenticator (or any authenticator app) |
| Shared role keys | Getting started | None |

AI agents always keep their agent keys. Only people move.

Every approval, review and policy change is sealed with the person's own email, and so is every console sign-in.

## Named accounts

```bash
witness users add grace@altar.org --role approver --name "Grace A."
witness users add olu@altar.org --role operator --workspace altar
witness users list
witness users disable olu@altar.org     # open sessions end within a minute
witness users reset grace@altar.org     # new password; authenticator set up again
```

`add` prints a one-time password. Send it to the person privately. At their first sign-in, the console shows a setup key for their authenticator app, and they confirm it with a code. After that, each sign-in needs the password and a fresh code. A code can't be used twice.

Run the server with `--users data/users.json` (or `WITNESS_USERS_FILE`). The file holds password hashes and authenticator secrets: keep it readable by the Witness service only, and back it up with the evidence.

Protection:
- 5 wrong attempts lock the account for 15 minutes, from any address.
- A wrong password and an unknown account get the same answer.
- Sessions last 8 hours.

## Company login (OpenID Connect)

1. In your identity provider, register a web application:
   - Sign-in redirect URL: `https://<your Witness address>/api/sso/callback`
   - Scopes: `openid email profile`
   - Include the person's groups in the ID token (Entra: *Token configuration → Add groups claim*; Okta: a `groups` claim on the authorization server).
2. Create groups, for example *Witness Auditors*, *Witness Approvers*, *Witness Operators* and *Witness Admins*.
3. Start Witness with:

```bash
WITNESS_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
WITNESS_OIDC_CLIENT_ID=<application id>
WITNESS_OIDC_CLIENT_SECRET=<secret>
WITNESS_PUBLIC_URL=https://witness.example.org
WITNESS_OIDC_ROLES="Witness Auditors=auditor; Witness Approvers=approver; Witness Operators=operator; Witness Admins=admin"
WITNESS_OIDC_LABEL=Microsoft            # text on the sign-in button
WITNESS_OIDC_DOMAINS=example.org        # optional: only these email domains
WITNESS_OIDC_GROUPS_CLAIM=groups        # optional: where the groups are
```

To limit a role to one workspace, write `Group=operator@workspace-id`. Someone in no listed group can't get in. Removing a person from the group, or disabling them at the company, stops their next sign-in. Sessions last 8 hours (`personSessionHours`).

Witness uses the authorization code flow with PKCE. It checks the ID token's signature against the provider's published keys, and checks the issuer, audience, expiry and nonce.

## Switching off shared keys

Once everyone can sign in as themselves, start Witness with `--no-shared-sign-in` (or `WITNESS_SHARED_SIGNIN=off`). After that:

- Auditor, approver and operator keys stop working.
- All-in-one workspace keys work for agents only.
- `WITNESS_API_KEY` remains as the **emergency key** for when company login is down. The console labels it as such, and each sign-in with it is sealed and logged.
