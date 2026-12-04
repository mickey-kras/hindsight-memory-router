# Hardware-key console mode

[Documentation](../README.md) | [Repository](../../README.md)

Hardware-key console mode is off by default.
When you turn it on, the review console and the admin quarantine routes accept only FIDO2 security keys through WebAuthn.
Admin tokens and principal tokens do not work on these routes.
Each review action needs a new PIN entry and a new touch on the key.
Thus, a stolen console session alone cannot approve, reject, or clean up items.

With the mode off, the API and the console work as before.
This includes token consoles, consoles with host authentication (`auth: "host"`), and the `https-sidecar` wrap provider.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `QUARANTINE_HARDWARE_KEY_MODE` | `false` | Turns the mode on. Admin quarantine routes then need a security key session |
| `WEBAUTHN_RP_ID` | unset | WebAuthn relying party ID: the host name of the console, without a scheme or port |
| `WEBAUTHN_ORIGINS` | unset | Comma-separated list of exact console origins, with the port |
| `QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS` | `900` | Lifetime of a console session without a confirmed action. Range: `60` to `3600`. The absolute limit is 12 hours from sign-in |
| `QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP` | `false` | When `true`, postpone also needs a new touch |

The router adds the console routes under `/auth/console/` only when you set `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS`.
Set both values, or neither. Startup fails when you set only one.
The mode needs both values.

`WEBAUTHN_RP_ID` must be a lowercase host name. An IP address is not a valid relying party ID.
Each origin must use HTTPS. Only `localhost` can use HTTP.

The host of each origin must be the RP ID or a subdomain of the RP ID.
Include the port when the console does not use port 443.
For example, for Tailscale Serve HTTPS on port 9996:

```bash
WEBAUTHN_RP_ID=router.example.ts.net
WEBAUTHN_ORIGINS=https://router.example.ts.net:9996
```

## Startup checks

With the mode on, startup fails closed in these conditions:

- The router has fewer than 2 enrolled security keys.
- The wrap provider is `rsa-oaep` and `QUARANTINE_ADDITIONAL_PUBLIC_KEYS` is empty. The mode needs at least 2 decrypt recipients, so that the loss of one key does not lock the review.

The `https-sidecar` provider skips the recipient check.
The router cannot count the keys behind a sidecar.
Make sure that your sidecar wraps each data key for at least 2 independent keys.

## Enroll the first keys

Enroll at least 2 keys before you turn the mode on.
Keep one of them as a backup in a safe place.

1. Set `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS`. Keep `QUARANTINE_HARDWARE_KEY_MODE=false`. Restart the router.
2. Open the console on one of the configured origins. Connect with the read and review tokens.
3. Select **Security keys**. Type a label and select **Enroll key**. Enter the PIN and touch the key.
4. Do step 3 again for the backup key.
5. Set `QUARANTINE_HARDWARE_KEY_MODE=true` and restart the router.

With the mode off, the review admin token enrolls keys through `POST /auth/console/credentials/options` and `POST /auth/console/credentials`.
With the mode on, an assertion from an enrolled key must confirm each enrollment and each removal.
The router never lets the number of enrolled keys go below 2.
When you remove a key, the router also ends the sessions of that key.

Each key must do user verification (PIN) and user presence (touch).
The router stores the credential ID, the public key, the signature counter, and the label in the `console_credentials` table.
The table is in the router database, SQLite or PostgreSQL.
The router stores single-use challenges in `console_challenges`.
For each session, `console_sessions` keeps only a SHA-256 digest of the token.

## Sign-in and confirmation

The console calls `GET /auth/console/mode` without a token.
When the mode is on, the console shows **Sign in with security key** in place of the token form.
An assertion from any enrolled key opens a console session.
`QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS` sets the lifetime of the session.

The console keeps the session token in `sessionStorage` only.
The console shows the time that remains in the session.
A verified confirmation of an action starts the session lifetime again.
A session ends 12 hours after sign-in at the latest, and a confirmation does not move the end time past that limit.
After that limit, sign in again with the security key.

The router asks for the same proof at sign-in: one assertion with user verification.
A refused confirmation does not change the session, and an ended session stays ended.
The console reads the new end time from `GET /auth/console/session` after each action.

When the session ends, the console asks for the security key again on the same page.
The open item, its decrypted view, and the imported decryption key stay in the tab.
Sign in again, then repeat the action that the router refused.
The console removes the decryption key only when you sign out, replace the key, or close the tab.

These actions need a new assertion (step-up) each time:

- Approve, reject, reconcile, and revoke of an item.
- Bulk approve and bulk reject of a set of items. One assertion confirms the full set.
- Cleanup with `dry_run: false`. A preview does not need an assertion.
- Postpone and bulk postpone, only when `QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP=true`.

A scan of a held item with the current rules (`reevaluate`) needs a console session and no assertion.
This scan releases nothing and does not change the review state.

For each action, the console first calls `POST /auth/console/step-up/options`.
The router issues a challenge that works one time and expires after 2 minutes.
The router binds the challenge to the action, the quarantine ID, and the SHA-256 of the item.
For reconcile, the binding also has the reconcile action and the decision.
For cleanup, the binding has the scope, the reasons, `older_than`, and the expected count from the preview.
The router deletes the challenge at its first use, also when the check fails.

The router rejects an assertion in these conditions:

- The challenge is for another item, digest, or action (`409 hardware_key_binding_mismatch`).
- The challenge expired, another request used it, or it belongs to another session (`401 hardware_key_challenge_invalid`).
- The origin, the RP ID, the PIN flag, the touch flag, or the signature is not correct (`401 hardware_key_assertion_invalid`).
- The key uses a signature counter, and the counter did not increase. A cloned key can cause this.

### One assertion for a set of items

One assertion can confirm a bulk approve, a bulk reject, or a bulk postpone of 1 to 50 items.
The console calls `POST /auth/console/step-up/options` with the action `bulk_approve`, `bulk_reject`, or `bulk_postpone` and the list of items.
Each entry has the quarantine ID, the SHA-256, and the `updated_at` that the reviewer saw.
If an item changed, the router returns `409 quarantine_review_changed` and issues no challenge.

The router binds the challenge to the bulk action, the number of items, and one SHA-256.
The router calculates this SHA-256 from the sorted list of quarantine ID, `updated_at`, and item SHA-256 of each item.
Thus the assertion is valid only for that action and that exact set of item versions.
The assertion is not valid for a different set, a part of the set, a different action, or a single-item route.

Then the console calls the bulk operation of that action with the same items and the assertion.
The router reads the items again, calculates the binding again, and examines the assertion one time.
If the check fails, the router applies no item.
After a correct check, the router applies each item with the SHA-256 that the assertion confirmed.
For approval, the router also compares the decrypted object of each item with the SHA-256 of that item.

The audit trail of each item gets its own `hardware_key_confirmed` event.
The event has the action, the key, `bulk_sha256`, `bulk_count`, and the recipient key ID when the console sends one.
The single-item routes do not change. Each single-item action still needs its own assertion.

## Tokens in hardware-key mode

With the mode on, `/admin/quarantine/*` returns `401 hardware_key_session_required` for all admin tokens.
This includes the read, review, cleanup, and legacy tokens.
Principal tokens get the same error on these routes.
The router logs each refusal as an authentication failure.

`/metrics` continues to accept the admin read token.
Metrics do not change quarantine state, and a metrics scraper cannot do a WebAuthn ceremony.

A console with host authentication (`auth: "host"`) does not support the mode.
The host proxy sends admin tokens, and the router refuses them.
Use the token console for hardware-key mode.

## Recovery

When you lose access to the enrolled keys, use the offline path:

1. Stop the router.
2. Set `QUARANTINE_HARDWARE_KEY_MODE=false` in the router configuration.
3. Start the router. The admin tokens work again.
4. Enroll new keys with the review token, and remove the lost keys.
5. Set `QUARANTINE_HARDWARE_KEY_MODE=true` and restart the router.

While keys stay enrolled and the mode is off, each start logs the warning `hardware_key_mode_disabled`.
Each start also writes an audit event with the number of enrolled keys.
Thus, the audit history shows each time that the mode was off.
Any person who can change the router configuration can use this path.
Protect the configuration as you protect the admin tokens.

## Audit

The router records the security key that confirmed each action:

- The action event (for example `approved` or `rejected`) has the actor `hardware_key:<credential>`.
- An extra `hardware_key_confirmed` event records the action and the credential. For cleanup, the router writes this event on `quarantine_cleanup`.
- The `admin_action` log event has the `credential_ref` field.
- Enrollment and removal write `credential_enrolled` and `credential_removed` events on `console_credentials`. With the mode on, these events also have `confirmed_by`.

`<credential>` is the lowercase hex SHA-256 of the WebAuthn credential ID.
Logs and events never contain challenges, assertions, public keys, or session tokens.

An approval can also send the recipient `key_id` that decrypted a `version: 2` envelope.
The console sends the key ID of the imported key or the key ID from the review agent.
The router makes sure that the envelope has a wrap for this key ID, or it returns `409 recipient_key_mismatch`.
The router then records the key ID as `decrypt_key_id` in the `hardware_key_confirmed` event and in the `admin_action` log event.
The review agent also records the key ID in the `key_id` column of its local audit database.
`version: 1` envelopes have one wrap, so they have no key ID.
