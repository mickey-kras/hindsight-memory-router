# Hardware-key console mode

[Documentation](../README.md) | [Repository](../../README.md)

Hardware-key console mode is off by default.
When you turn it on, the review console and the admin quarantine routes accept only FIDO2 security keys through WebAuthn.
Admin tokens and principal tokens do not work on these routes.
Each review action needs a new PIN entry and a new touch on the key.
Thus, a stolen console session alone cannot approve, reject, or clean up items.

With the `rsa-oaep` wrap provider, the mode also makes decryption hardware-only.
Only a key that a YubiKey made can be a decrypt recipient, and the console does not import a software key.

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
| `QUARANTINE_RECIPIENT_ATTESTATIONS` | unset | PIV attestation of each `rsa-oaep` decrypt recipient. With the mode on, each recipient needs one entry. See [Attested decrypt recipients](#attested-decrypt-recipients) |
| `QUARANTINE_PQ_WRAP` | `off` | `hybrid` or `pq-only` adds an ML-KEM-768 key wrap to each new item. See [Post-quantum key wrap](#post-quantum-key-wrap) |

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
- The wrap provider is `rsa-oaep` and a decrypt recipient has no valid PIV attestation. The error message gives the key ID of that recipient.

The `https-sidecar` provider skips the two recipient checks.
The sidecar owns its keys, and the router cannot count or examine them.
Make sure that your sidecar wraps each data key for at least 2 independent keys.

## Attested decrypt recipients

With the mode on and the `rsa-oaep` provider, a software key cannot be a decrypt recipient.
Each recipient must be an RSA key that a YubiKey made in PIV slot 9d, the key management slot.
A PIV attestation is the proof.

The YubiKey signs an attestation certificate for the key in slot 9d with the attestation key in slot F9.
Yubico signs the certificate of slot F9.
The router contains the root certificates that Yubico publishes for PIV attestation.
It also contains the intermediate certificates of Yubico for firmware 5.7.4 and later.

At startup, the router does these checks for `QUARANTINE_PUBLIC_KEY` and for each key in `QUARANTINE_ADDITIONAL_PUBLIC_KEYS`:

- Each signature in the certificate chain is correct, and the chain ends at a Yubico root in the router.
- The current time is in the validity period of each certificate.
- The public key in the attestation certificate is the recipient public key.
- The attestation certificate is for slot 9d. It has the firmware extension `1.3.6.1.4.1.41482.3.3` and the policy extension `1.3.6.1.4.1.41482.3.8` of Yubico.

If one check fails for one recipient, startup fails.
The error message gives the key ID and the cause. It never contains a key or a certificate.

Make the key on the YubiKey. A key that you import into a YubiKey cannot get an attestation.
For each YubiKey, export the attestation certificate of slot 9d and the certificate of slot F9.
Then read the recipient public key from the attestation certificate:

```bash
ykman piv keys attest 9d slot-9d-attestation.pem
ykman piv certificates export f9 slot-f9.pem
openssl x509 -in slot-9d-attestation.pem -pubkey -noout > recipient-public.pem
```

Each entry of `QUARANTINE_RECIPIENT_ATTESTATIONS` has the recipient key ID, a colon, and the base64 of the PEM certificates.
Put the attestation certificate of slot 9d first and the certificate of slot F9 after it.
One entry can contain a maximum of 6 certificates.

```bash
KEY_ID=$(openssl pkey -pubin -in recipient-public.pem -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
echo "$KEY_ID:$(cat slot-9d-attestation.pem slot-f9.pem | base64 | tr -d '\n')"
```

Put a comma or whitespace between the entries:

```bash
QUARANTINE_RECIPIENT_ATTESTATIONS=<key_id>:<base64-pem-certificates>,<key_id>:<base64-pem-certificates>
```

Startup fails when an entry has a key ID that is not a decrypt recipient, or when two entries have the same key ID.
Startup also fails when you use the setting with `QUARANTINE_WRAP_PROVIDER=https-sidecar`.
While the mode is off, the router does not read the setting.

With the mode on, `GET /auth/console/mode` gives the `key_id` of each `rsa-oaep` recipient and the result `attested`.
The list is empty when the mode is off and with the `https-sidecar` provider.

## Decryption in the console

With the mode on, the console does not show the field for a pasted PKCS8 key.
The console also refuses to import such a key.
Decrypt each item with the [local review agent](../operations/quarantine-review.md#provider-wrapped-and-hardware-key-review).
The agent uses the key in slot 9d of the YubiKey through PKCS#11.
Thus, without one of the YubiKeys, you cannot decrypt in the console.
With the mode off, the console shows the pasted key and the review agent as before.

### Decrypt with a security key in the browser

An enrolled security key can also decrypt in the browser, without the review agent.
This path uses the WebAuthn PRF extension and the `rsa-oaep` provider.
The `https-sidecar` provider does not support it.

1. Sign in and open **Access > Security keys**.
2. Select **Enable decryption** on the row of the key that is in the reader.
3. Complete each prompt with that same key. The browser asks two or three times.

The browser makes a second credential on the key, because a key enables PRF only when it makes a credential.
The browser then makes an RSA key pair and encrypts the private key with the PRF output of the new credential.
The router stores the public key and the encrypted private key, and adds the public key to the recipients of each new item.
The PRF output and the private key do not leave the browser tab.
Do the procedure one time for each key.

A key decrypts only the items that the router quarantines after you enable decryption for it.
The router never wraps stored items again, thus it cannot add a recipient to an older item.
Use the review agent for the older items.

On an item, **Decrypt with security key** asks for one PIN and one touch.
The tab then keeps the private key in memory, not extractable, until you sign out or close the tab.
Each approval still needs its own confirmation.

When you remove an enrolled key, the router also removes its decrypt key.
New items then do not have that recipient.
The configured recipients and the decrypt keys together cannot be more than eight.
The router refuses a new decrypt key above this limit.
Startup fails when a configuration change makes the total larger than the limit.

The browser and the key must support PRF, which is the CTAP `hmac-secret` extension.
If they do not, the console reports that the key gives no PRF output, and you use the review agent.
Support for external keys is different in each browser and each operating system, and for USB and NFC.
Do a test on each device before you rely on this path.

The router cannot make sure that the stored private key came from a security key.
It trusts the confirmation of the enrolled key that sent it.

## Post-quantum key wrap

RSA-OAEP does not protect an item from an attacker who stores the encrypted item now and has a quantum computer later.
`QUARANTINE_PQ_WRAP` adds ML-KEM-768 (FIPS 203) to the key wrap of each new item.
The setting needs `QUARANTINE_HARDWARE_KEY_MODE=true` and the `rsa-oaep` provider. Startup fails without them.

| Value | Key wrap of a new item | What decrypts an item |
| --- | --- | --- |
| `off` | RSA-OAEP-SHA256 | The review agent with a YubiKey, or a security key in the browser |
| `hybrid` | RSA-OAEP-SHA256 and ML-KEM-768 | A security key in the browser and the review agent with a YubiKey. An item needs the two |
| `pq-only` | ML-KEM-768 | A security key in the browser |

With `hybrid`, an attacker must break RSA and ML-KEM to read an item.
The RSA private key stays on the YubiKey, thus an item also needs the hardware token.
With `pq-only`, the item key does not depend on RSA.
Use `pq-only` when you do not want an RSA key in the decryption of new items.
The RSA recipients and their attestations stay in the configuration, because older items and the startup checks need them.

The YubiKey PIV applet has no ML-KEM key. Thus the ML-KEM private key is not on the token.
The browser makes the ML-KEM key pair and encrypts the 64-byte seed of the key with AES-256-GCM.
The AES key comes from the PRF output of the security key, as for the RSA decrypt key.
The router stores the public key and the encrypted seed. It cannot decrypt the seed.

To enable the key wrap:

1. Set `QUARANTINE_PQ_WRAP=hybrid` and start the router again.
2. Sign in and open **Access > Security keys**.
3. Select **Enable decryption** for each key. Do this for at least 2 keys, so that the loss of one key does not lock the review.
4. For `pq-only`, change the setting after step 3 and start the router again.

While no security key has an ML-KEM decrypt key, the router continues to write RSA-OAEP envelopes.
At startup it then logs `configuration_warning` with the reason `pq-wrap-without-ml-kem-key`.
A key that has only an RSA decrypt key shows **Enable decryption** again. The new decrypt key is an ML-KEM key.

To decrypt a `hybrid` item:

1. Select **Decrypt with security key** and complete the prompt. The browser opens the ML-KEM share.
2. Type the review agent credential and decrypt. The console sends the envelope and the ML-KEM share to the agent on the loopback address.
3. The agent opens the RSA share with the YubiKey and derives the item key from the two shares.

For a `pq-only` item, step 1 decrypts the item. The review agent refuses these items.

These limits apply:

- The router does not encrypt stored items again. An item keeps the key wrap that it got when the router quarantined it.
- The offline `memory-router-decrypt-quarantine` CLI does not decrypt items that have an ML-KEM key wrap.
- WebCrypto has no ML-KEM. The tab keeps the ML-KEM private key as bytes in memory until you sign out or close the tab. It is not a key that the browser makes not extractable.
- If you lose all the security keys that have an ML-KEM decrypt key, you lose the items with an ML-KEM key wrap.
- The router keeps a maximum of eight ML-KEM decrypt keys. This limit is separate from the RSA recipient limit.
- The WebAuthn sign-in and the confirmations use the signature algorithms of the security key. These are not post-quantum algorithms. They protect the session, not the stored items.

The format of the envelope is in [Quarantine encryption](quarantine.md#post-quantum-key-wrap-version-3).

## Move to hardware-only decryption

In the hardware-only layout, each `rsa-oaep` recipient is on a YubiKey:

- `QUARANTINE_PUBLIC_KEY` is the slot 9d public key of the first YubiKey. The primary recipient does not have to be a software key.
- `QUARANTINE_ADDITIONAL_PUBLIC_KEYS` has the slot 9d public key of the second YubiKey.
- `QUARANTINE_RECIPIENT_ATTESTATIONS` has one entry for each of these two keys.

Items that the router encrypted to the software key stay readable with that key.
You cannot revoke this, because the router never wraps stored items again.
The change protects only the items that the router stores after the change.

1. Make an RSA key in slot 9d of each YubiKey and export the attestations. See [Attested decrypt recipients](#attested-decrypt-recipients).
2. Switch the recipients. Set the three settings to the YubiKey values and restart the router. New items now have only the hardware recipients.
3. Clear or approve the old pending and postponed items. Only the software key can decrypt them. The console imports that key only while `QUARANTINE_HARDWARE_KEY_MODE=false`. Reject and cleanup do not need a decryption.
4. Destroy the software private key and each copy of it.
5. Set `QUARANTINE_HARDWARE_KEY_MODE=true`, if it is not on, and restart the router.

After a router upgrade, a router that has the mode on and a software recipient does not start.
Do the steps above. Alternatively, set `QUARANTINE_HARDWARE_KEY_MODE=false` until the YubiKey recipients are ready.

## Enroll the first keys

Enroll at least 2 keys before you turn the mode on.
Keep one of them as a backup in a safe place.

1. Set `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS`. Keep `QUARANTINE_HARDWARE_KEY_MODE=false`. Restart the router.
2. Open the console on one of the configured origins. Connect with the read and review tokens.
3. Open **Access > Security keys**. Type a label and select **Enroll key**. Enter the PIN and touch the key.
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
The console shows no token form before the router answers, or when the request fails.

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
The open item and its decrypted view stay in the tab.
Sign in again, then repeat the action that the router refused.

These actions need a new assertion (step-up) each time:

- Approve, reject, reconcile, and revoke of an item.
- Approve of an item with its secret values masked.
- Bulk approve and bulk reject of a set of items. One assertion confirms the full set.
- Bulk approve and bulk remove of a set of intake documents. One assertion confirms the full set.
- Cleanup with `dry_run: false`. A preview does not need an assertion.
- Postpone and bulk postpone, only when `QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP=true`.

A scan of a held item with the current rules (`reevaluate`) needs a console session and no assertion.
This scan releases nothing and does not change the review state.
The same applies to the preview of a masked approval (`mask_preview`).

For each action, the console first calls `POST /auth/console/step-up/options`.
The router issues a challenge that works one time and expires after 2 minutes.

The router binds the challenge to the action, the quarantine ID, and the SHA-256 of the item.
For reconcile, the binding also has the reconcile action and the decision.
For a masked approval, the binding also has the SHA-256 of the masked text.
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

A set of 1 to 50 intake documents works in the same way, with the actions `intake_bulk_approve` and `intake_bulk_remove`.
Each entry has the document ID and the SHA-256 of the file that the reviewer saw.
The router binds the challenge to the action, the number of documents, and one SHA-256 of the sorted list.
If the file of a document changed, the router returns `409 intake_document_changed` and issues no challenge.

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

This recovery does not change with attested recipients.
It gives back the access to the console, not the access to the item contents.
If you lose all the YubiKeys that are decrypt recipients, you lose the items that the router encrypted to them.
No other key can decrypt those items.
Keep the second YubiKey in a safe place.

## Audit

The router records the security key that confirmed each action:

- The action event (for example `approved` or `rejected`) has the actor `hardware_key:<credential>`.
- An extra `hardware_key_confirmed` event records the action and the credential. For cleanup, the router writes this event on `quarantine_cleanup`.
- The `admin_action` log event has the `credential_ref` field.
- Enrollment and removal write `credential_enrolled` and `credential_removed` events on `console_credentials`. With the mode on, these events also have `confirmed_by`.
- `enable_decrypt` writes a `decrypt_key_enabled` event on `console_credentials` with the credential and the `key_id` of the new recipient.

`<credential>` is the lowercase hex SHA-256 of the WebAuthn credential ID.
Logs and events never contain challenges, assertions, public keys, or session tokens.

An approval can also send the recipient `key_id` that decrypted a `version: 2` envelope.
The console sends the key ID from the review agent.
The router makes sure that the envelope has a wrap for this key ID, or it returns `409 recipient_key_mismatch`.
The router then records the key ID as `decrypt_key_id` in the `hardware_key_confirmed` event and in the `admin_action` log event.
The review agent also records the key ID in the `key_id` column of its local audit database.
`version: 1` envelopes have one wrap, so they have no key ID.
