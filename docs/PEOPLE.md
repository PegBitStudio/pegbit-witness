# People: giving each person their own sign-in

Each person signs in to the console with their own email, their own password, and a code from an authenticator app. Any email address works: a company address, Zoho, Gmail or a personal one. You do not need company single sign-on.

## How it works

1. **An administrator invites.** Open **People** in the console, choose **Invite people**, type one or more emails (one per line, or separated by commas) and pick a role. Everyone in the list gets that role.
2. **Witness makes a one-time link for each person.** If email sending is set up, Witness emails it automatically. If not, or if an email fails, the link is shown so you can copy it and send it privately.
3. **The person chooses a password.** They open the link, choose a password (12 characters or more), and add Witness to an authenticator app by **scanning a QR code** (or typing a setup key if they cannot scan).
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

## My account

Every person has a **My account** page in the console: change their own password, set the authenticator app up again (a new phone, or a lost one), and **Sign out everywhere**. Changing the password or the authenticator signs out the person's other devices. Each change is sealed in the evidence (never the password itself). People who sign in with a company login manage these at their company login instead.

## Who signed in

On **People**, the **Recent sign-ins and changes** list shows who signed in, who was invited, changed or removed, when, and from which address. It is read from the evidence, so it cannot be edited.

## Removing someone

**Switch off** stops them signing in and keeps the account. **Remove** deletes the account. Either way they are signed out within a minute, and what they did stays in the evidence under their name.

## Switching shared keys off

When everyone has their own sign-in, set `WITNESS_SHARED_SIGNIN=off` on the server and restart. Role keys stop opening the console, and the admin key becomes emergency-only (every use is sealed). Agent keys keep working for agents.

## Email sending (recommended)

With email sending on, invitations and reset links go out automatically, and people can use **Forgot your password?** on the sign-in page.

```
WITNESS_SMTP_URL=smtps://user:password@smtp.example.com:465
WITNESS_MAIL_FROM=PegBit Witness <witness@example.com>
WITNESS_DASHBOARD_URL=https://witness.example.com/console/
```

- Use `smtps://` (port 465) or `smtp://` (port 587, upgraded with STARTTLS). Witness refuses to send a link over an unencrypted connection.
- If the user name or password contains `@`, `:`, `/` or `#`, write it percent-encoded (`@` is `%40`).
- `WITNESS_DASHBOARD_URL` is the address links point at. Set it to the address people really use.

Usual settings for common mail services (check your provider's current guidance):

| Service | `WITNESS_SMTP_URL` | Notes |
|---|---|---|
| Zoho Mail | `smtps://you%40yourdomain.com:APP-PASSWORD@smtp.zoho.com:465` | Use `smtp.zoho.eu` or the address for your region. With two-factor on, make an app password. |
| Google Workspace or Gmail | `smtps://you%40yourdomain.com:APP-PASSWORD@smtp.gmail.com:465` | Needs an app password. |
| Microsoft 365 | `smtp://you%40yourdomain.com:PASSWORD@smtp.office365.com:587` | SMTP sign-in must be allowed for that mailbox. |
| Amazon SES | `smtps://SMTP-USER:SMTP-PASSWORD@email-smtp.REGION.amazonaws.com:465` | The sender address must be verified in SES. |
| Your own mail server | `smtp://user:password@mail.example.com:587` | Needs TLS. |

After setting it, open **People** and choose **Send test email**. Witness sends a test message to someone already on the list and shows the mail server's reason if it fails. If an invitation email does not go, the link is still shown, with the reason, so nobody is stuck.

## How long you stay signed in

You stay signed in while you use the console. After 8 hours without using it you are signed out, and after 24 hours in total everyone signs in again. An update or restart does **not** sign people out: signed-in people are remembered in `sessions.json`, saved beside the accounts file (set `WITNESS_SESSIONS_FILE` to move it; it keeps only a hash of each sign-in, never the cookie itself). Sign-ins with a shared access key are not remembered, so changing a key still ends them.

## Where accounts are kept

In `users.json` beside the evidence (for example `/data/witness/users.json`), or wherever `WITNESS_USERS_FILE` points. It holds password hashes and authenticator secrets, never passwords or usable links. Keep it readable by the Witness service only, and include it in backups. The location must be writable: put it on the evidence volume (for example `/data/witness/users.json`). If it is not, Witness warns at start-up and tells you when an invitation cannot be saved.

## What is recorded

Invitations, accepted invitations, role changes, resets, removals and every sign-in are sealed in the evidence of each workspace they touch, with the person's name and where the request came from.
