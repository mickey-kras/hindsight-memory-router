# Knowledge intake

[Documentation](../README.md) | [Repository](../../README.md)

Knowledge intake puts documents, such as books and team docs, into a bank that agents can only read.
This release adds the source configuration, the reference scan profile, the recall path of an intake bank, and the upload source.
It also adds the conversion, the review, the publication, and the Intake list of the console.
A later release adds the pull sources.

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

To rotate a key, remove it from the `contributors` list and enroll a new key.
Each key is independent, so a rotation does not affect other contributors.

## Conversion

A background task of the router converts each document to plain text.
The task reads the envelope, checks the signature again, and decrypts the file.
The conversion stops if the `contributors` list no longer has the key.

The router converts each file in a new Python process:

- The process gets the file on its standard input and has no environment variables.
- The process has limits of 60 seconds of CPU time, 1 GiB of memory, no file writes, and no child processes.
- The router stops the process after 90 seconds.
- An audit hook refuses network calls, process calls, and file changes before the process reads the file.

The converters are:

- `txt` and `md`: strict UTF-8.
- `pdf`: `pypdf`. The router refuses an encrypted PDF and a PDF of more than 5,000 pages.
- `epub`: the Python standard library. The router reads the files of the spine in sequence. It refuses an EPUB with `META-INF/encryption.xml`, more than 5,000 entries, or a path outside the book.

The text of a document can have no more than 8 MiB.
The router stores no plaintext.
It converts the envelope again for each preview and each publication.

## Review

The router divides the text into chunks of not more than 4,000 characters, at paragraph boundaries when possible.
It scans the title and each chunk with the reference profile.
The title becomes the context of each memory, so its findings also count.
Text that a reader cannot see is a blocking `hidden_text` finding.
Examples are PDF text in render mode 3, and EPUB text with the `hidden` attribute, `display: none`, or `visibility: hidden`.

The router stores each finding without the matched text, with the index of its chunk.
It stores no more than 50 findings for each document.

A document moves through these states:

| State | Meaning |
| --- | --- |
| `received` | The router registered the upload. |
| `converting` | The router converts and scans the document. |
| `pending_review` | The document waits for an operator. |
| `approved` | The librarian publishes the document next. |
| `publishing` | The librarian writes the document to the bank. |
| `published` | The bank holds the document. |
| `failed` | The file did not convert. The `error` value gives the reason. |
| `rejected` | An operator refused the document. |
| `removed` | An operator removed the document. |
| `removing` | The router deletes the document from the bank. The librarian does not publish it. |
| `superseded` | A newer version of the same edition replaced the document. |

A `manual` source puts each document in `pending_review`.
An `auto` source approves a document with no blocking finding.
A blocking finding holds a document of an `auto` source in `pending_review`.

A worker claims a document while it converts or publishes it.
A claim that does not change for 15 minutes belongs to a stopped worker.
The router then puts a `converting` document back in `received` and a `publishing` document back in `approved`.
The worker renews its claim after each retain batch, so the router does not take a long publication from a live replica.

## Publication

The `librarian` principal writes each approved document to the bank of its source, and only to that bank.
Each chunk is one memory with the document ID of the document.
The tags are `source:`, `contributor:`, `sha256:`, `format:`, and `kind:upload`.

The router sends the chunks in batches within the retain limits of the router.
The first batch replaces the document in the bank, and the next batches append to it.
If one chunk is larger than the byte limit of a retain, the document changes to `failed`, and the router sends nothing.
Hindsight processes each batch asynchronously.
The audit event `intake_published` gives the operation IDs of the batches.

When a new version publishes, the router deletes the earlier published versions from the bank.
A rejected or waiting version between them does not stop this.
All earlier versions change to `superseded`, also if they wait for review.
Thus an earlier version cannot publish after a newer version.

Hindsight can still have a retain of an earlier version in its queue.
Until that retain is complete, the new version stays in `approved`, and the task tries again on its next pass.
Thus a queued retain cannot write a deleted version again.

The versions of one document publish one at a time.
While another worker publishes an earlier version, the new version waits in `approved`.
If a newer version publishes first, an earlier version changes to `superseded` and does not publish.

If Hindsight does not accept a batch or does not return its operation ID, the document goes back to `approved`, and the task tries again.
The router keeps the operation ID of each accepted batch.
Thus a remove also deletes the accepted batches of a document that did not publish completely.
The next try keeps these IDs, and it starts only after Hindsight completes those batches.
The task writes `intake_pipeline_failed` to the log for each failed pass.

## Console

The Intake list of the console shows the documents, their state, and their findings.
The detail of a document converts the envelope again.
It shows the first 2,000 characters of the text and up to five chunks with findings.

The operator can do these actions:

- Approve a `pending_review` document.
- Reject a `received`, `pending_review`, or `failed` document. The router deletes the envelope.
- Remove a document in a state other than `converting` and `publishing`. The router deletes a published document from the bank and deletes the envelope. If the retain of the document in Hindsight is not complete, the router returns 409 `intake_retain_in_progress`. Try again later.

While the router deletes the document from the bank, the document is in `removing`, so the librarian cannot publish it at the same time.
If the delete fails, the document goes back to its earlier state.
If the router stops during a remove, the document stays in `removing`. After 15 minutes, an operator can remove it again.

In hardware-key mode, each action needs a security key assertion.
The assertion binds the action, the document ID, and the SHA-256 of the file.
Each action writes an audit event with the actor.

## Limitations

- The `hidden_text` check finds hidden PDF text only by its render mode. A scanned PDF with an OCR text layer usually uses render mode 3, so a review is necessary for it.
- The router scans each batch of 32 chunks separately. The scan does not find a value that spans two batches.
- The router converts files to plain text only. It does not keep the layout, images, or tables.
- Hindsight processes the retain asynchronously. The `published` state shows that Hindsight accepted all batches, not that it completed them.
