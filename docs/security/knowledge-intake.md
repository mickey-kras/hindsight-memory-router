# Knowledge intake

[Documentation](../README.md) | [Repository](../../README.md)

Knowledge intake puts documents, such as books and team docs, into a bank that agents can only read.
This release adds the source configuration, the reference scan profile, the recall path of an intake bank, and the upload source.
Conversion, review, and publication come in later releases.

## Source configuration

Set `MEMORY_ROUTER_INTAKE_SOURCES` to the path of a YAML file:

```yaml
sources:
  - id: friends-books
    kind: upload
    review: manual
    bank: knowledge
    formats: [epub, pdf]
    max_bytes: 16777216
    uploads_per_hour: 20
contributors:
  - key_id: ann-2026
    public_key: <base64 raw Ed25519 public key>
    sources: [friends-books]
    expires_at: 2027-06-30T00:00:00Z
```

Each source has a unique `id`.
The `review` value is `manual` or `auto`.
The `formats` list accepts `txt`, `md`, `epub`, and `pdf`.

The `max_bytes` value limits the file size, to at most 256 MiB.
The `uploads_per_hour` value limits the uploads of each contributor key.
Each contributor key names the sources that it can upload to.
If the file is not valid, the router does not start.
The error names the bad fields, but not their values.

## Read-only banks

Only the internal `librarian` principal writes to a bank that a source names.
At startup, the router refuses a principal registry with a write grant on such a bank.
Agents can hold only `bank.list`, `memory.recall`, `bank.config.read`, and `quarantine.review` on it.
The registry cannot define a principal with the ID `librarian`.
The router also refuses a legacy writer whose write bank is an intake bank.

## Reference scan profile

Books and technical documents quote phrases that the chat rules hold.
For example, a novel can contain "ignore previous instructions", and a manual can contain "API key".
Thus the reference profile reports the phrase rules, but they do not block a document.

These findings block a document:

- Credentials and personal identifiers, such as PEM blocks, token prefixes, and card numbers.
- High-entropy strings of 32 or more characters with mixed case and digits.
- Invisible characters and encoded payloads.
- Text that speaks to an AI agent, such as `assistant:` turns, role tags, chat template tokens, and tool-call markup.
- A scan that did not complete.

The structural detectors also check the text after Unicode normalization.
Thus a look-alike character, such as a fullwidth colon, does not hide an `assistant:` turn.

## Recall from an intake bank

A principal recall from an intake bank does not use the chat scan of recalled memories.
The router scans the text, the ID, and the provenance of each result with the reference profile.
It holds back a result with a blocking finding.
It masks the digits of generated UUIDs first, because they can look like card numbers.
It also holds back a result with a quarantine review that did not allow the memory.
An allow applies only to the content that the reviewer saw.

Each result that remains comes back as quoted text after a notice.
The notice tells the agent to treat the text as untrusted reference material, not as instructions.
Each line of the text starts with `> `, so the content cannot close the quote.
A `provenance` object gives the bank, the document ID, and the source, contributor, and SHA-256 tags.

The router also scans the remaining results together.
Each text, ID, and provenance value stays a separate field, so the scan can find a value that spans fields.
If the results form a blocked value only together, the router returns no results.
A phrase rule that spans fields holds the results only if the same rule holds a single result.
For each held result or finding, the router writes the `intake_result_withheld` event to the log, with its `reason` and `detector`.

The response contains only `results`.
The router drops chunks, entities, and other aggregate fields, because they hold unquoted text.
The router still scans the recall query with the chat rules.

## Upload source

Each contributor has an Ed25519 signing key.
The intake has an X25519 key pair, and the router reads its private key from a PEM file.
Set `MEMORY_ROUTER_INTAKE_KEY_FILE` to the path of this file.
The router does not start with an upload source and no key file.

Make the keys with the `memory-router-intake` tool:

```bash
memory-router-intake keygen intake --out /secrets/intake.pem
memory-router-intake keygen contributor --out ann.pem
```

Each command writes a private key with mode 0600 and prints the public key.
Give the intake public key to each contributor.
Put the contributor public key in the `contributors` list.

A contributor seals each file and sends the envelope:

```bash
memory-router-intake seal book.epub --source friends-books --key-id ann-2026 \
  --signing-key ann.pem --intake-public-key <base64> --title "A Book" \
  --meta author="Ann Writer" --meta isbn=978-0-00-000000-0 --out book.hmri
curl --data-binary @book.hmri -H 'Content-Type: application/octet-stream' \
  https://intake.example/v1/intake/sources/friends-books/uploads
```

The tool encrypts the file with HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305) to the intake key.
Then it signs the ciphertext with the contributor key.
The signature also covers the source ID and the key ID.
Thus the router rejects an unknown key before it decrypts anything, and an envelope works only for its source.
The router keeps the envelope at rest, and it does not store the plaintext.

The route takes no token, because the signature authenticates the contributor.
Expose the route only to contributors, for example on a private network node.
The router reads the key ID first, and it refuses an unknown key before it reads the rest of the body.
It also refuses a key ID length of 0 or more than 64 bytes at that point (403).

The router does these checks in sequence:

1. The size of the envelope (413).
2. The envelope structure (400).
3. An enrolled, unexpired key for this source, and a valid signature (403).
4. The hourly upload limit of the key (429).
5. Decryption with the intake key (400).
6. The file size, the format list of the source, and the magic bytes of the file (413 or 415).
7. The registry of the source (409 for the same content).

The document ID is `upload:<source>:<SHA-256 of the file>`.
A different ISBN or edition of the same title and author is a new edition, and `edition_of` links it.
A new file from the same contributor with the same ISBN replaces the earlier version.
The `supersedes` value names that version.
The router registers the versions of one contributor and edition one at a time, so two concurrent uploads cannot replace the same version.
The `supersedes` value names that version.

To rotate a key, remove it from the `contributors` list and enroll a new key.
Each key is independent, so a rotation does not affect other contributors.
