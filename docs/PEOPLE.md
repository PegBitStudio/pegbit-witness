# People: giving each person their own sign-in

Each person signs in to the console with their own email, their own password, and a code from an authenticator app. Any email address works: a company address, Zoho, Gmail or a personal one. You do not need company single sign-on.

## How it works

1. **An administrator invites.** Open **People** in the console, choose **Invite a person**, type their email and pick a role.
2. **Witness makes a one-time link.** Copy it and send it privately. If email sending is set up, Witness also emails it.
3. **The person chooses a password.** They open the link, choose a password (12 characters or more), and add Witness to an authenticator app.
4. **They are in.** Their name is sealed in the evidence with everything they do.

Nobody else ever sees their password. The link works once and expires after 7 days.

## The first administrator

Sign in once with the admin access key (`WITNESS_API_KEY`), open **People**, and invite yourself as **Administrator**. After that, use your own sign-in.

## Roles

| Role | Can do |
|---|---|
| Auditor | Look at everything. Change nothing. |
| Approver | Also approve or deny held actions, and freeze an agent. |
| Operator | Also change the policy and manage people in their workspace. |
| Administrator | Everything, in every workspace. |

An operator can only invite people into their own workspace, and cannot create administrators.

## Forgotten password or lost phone

An administrator opens **People** and chooses **Reset password** beside the person. This makes a one-time link (24 hours). The old password keeps working until the link is used. The authenticator app is set up again, which also covers a lost phone.

With email sending set up, people can also use **Forgot your password?** on the sign-in page.

## Removing someone

**Switch off** stops them signing in and keeps the account. **Remove** deletes the account. Either way they are signed out within a minute, and what they did stays in the evidence under their name.

## Switching shared keys off

When everyone has their own sign-in, set `WITNESS_SHARED_SIGNIN=off` on the server and restart. Role keys stop opening the console, and the admin key becomes emergency-only (every use is sealed). Agent keys keep working for agents.

## Email sending (optional)

```
WITNESS_SMTP_URL=smtps://user:password@smtp.example.com:465
WITNESS_MAIL_FROM=PegBit Witness <witness@example.com>
WITNESS_DASHBOARD_URL=https://witness.example.com/console/
```

Use `smtps://` (port 465) or `smtp://` (port 587, upgraded with STARTTLS). Witness refuses to send a link over an unencrypted connection. Set `WITNESS_DASHBOARD_URL` so links point at your real address.

## Where accounts are kept

In `users.json` beside the evidence (for example `/data/witness/users.json`), or wherever `WITNESS_USERS_FILE` points. It holds password hashes and authenticator secrets, never passwords or usable links. Keep it readable by the Witness service only, and include it in backups.

## What is recorded

Invitations, accepted invitations, role changes, resets, removals and every sign-in are sealed in the evidence of each workspace they touch, with the person's name and where the request came from.
