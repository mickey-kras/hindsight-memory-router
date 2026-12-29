# Knowledge intake

[Documentation](../README.md) | [Repository](../../README.md)

Knowledge intake puts documents, such as books and team docs, into a bank that agents can only read.
The router has two source kinds.
An upload source receives signed, encrypted files from enrolled contributors.
A pull source gets pages or files from a repository at scheduled times. It keeps a bank in sync with them.
Both kinds use the same conversion, review, publication, and Intake list of the console.

## Source configuration

Set `MEMORY_ROUTER_INTAKE_SOURCES` to the path of a YAML file:

```yaml
sources:
  - id: library
    kind: upload
    review: manual
    bank: knowledge
    formats: [epub, pdf]
    max_bytes: 16777216
    uploads_per_hour: 20
contributors:
  - key_id: ann-2026
    public_key: <base64 raw Ed25519 public key>
    sources: [library]
    expires_at: 2027-06-30T00:00:00Z
```

Each source has a unique `id`.
The `review` value is `manual` or `auto`.
The `formats` list accepts `txt`, `md`, `epub`, and `pdf`.

The `max_bytes` value limits the file size, to at most 256 MiB.
The `uploads_per_hour` value limits the uploads of each contributor key.

The optional `translation` value selects what the bank gets of a document in a different language. See [documents in other languages](#documents-in-other-languages).

The optional `shelves` value lists the shelves of the source. See [shelves](#shelves).

The optional `extraction` value selects the Hindsight extraction mode of the bank. See [extraction mode](#extraction-mode).
The optional `observations` value selects whether Hindsight makes observations from the bank. See [observations](#observations).

The optional `duplicate_hold` value is the text similarity, in percent, at which an `auto` source holds a document. See [the same text in a different file](#the-same-text-in-a-different-file).
Each contributor key names the sources that it can upload to.

The `contributors` list is optional. See [contributor keys](#contributor-keys).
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
- Invisible characters in a title, and encoded payloads.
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
A `provenance` object gives the bank, the document ID, the title, the shelf, and the source, contributor, and SHA-256 tags.

An agent can limit a recall to one shelf with the tag `shelf:<name>` and `tags_match: any_strict`.
The `recall` tool of the public connector has an optional `shelf` value for this.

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
The router does not start with an intake source and no key file.

Make the intake key with the `memory-router-intake` tool:

```bash
memory-router-intake keygen intake --out /secrets/intake.pem
```

The command writes the private key with mode 0600 and prints the public key.

### Invite, join, and send

The intake URL must use HTTPS.
Plain HTTP is valid only for `localhost` and for a loopback, private, or tailnet IP address.
With plain HTTP, the network can read the token of an invite.
The router does not start with a different HTTP URL, and the contributor tool does not send to one.

An invite is the short procedure to add a contributor.
Set `MEMORY_ROUTER_INTAKE_URL` to the base URL that contributors use, for example `https://intake.example`.
Then the operator selects **Invite** in **Contributors** on the **Access** page of the console.
The operator gives a display name and one or more upload sources.
The page shows one invite string, one time.

The invite string contains the intake URL, the intake public key, the source IDs, and a one-time token.
The token is a secret until the contributor uses it, so send the invite in a private message.
The router stores only a hash of the token.
An invite expires after 24 hours, and it enrolls one key.

The contributor installs the tool and runs two commands:

```bash
memory-router-intake join <invite>
memory-router-intake send document.epub
```

The `join` command makes the signing key on the machine of the contributor.
It sends only the public key and the token to the router.
The router enrolls the key for the sources of the invite, and it sets the [key lifetime](#key-lifetime).
The command writes the key and a profile with mode 0600.
The folder is `~/.config/memory-router-intake`, or `%APPDATA%\memory-router-intake` on Windows.
The `--home` option or `MEMORY_ROUTER_INTAKE_HOME` selects a different folder.

If the answer of the router does not arrive, the command keeps the key.
Run the same `join` command again: the router gives the same answer for the same invite and the same key.

The `send` command seals each file and uploads it.
It reads the title, the author, and the ISBN from the metadata of an EPUB or a PDF file.
If a file has no title, the command stops before it sends a file, and it asks for `--title`.
The `--meta key=value` option adds or replaces metadata.
The `--source` option is necessary only for a key with more than one source.

The command shows one line for each file.
If it cannot reach the intake, it stops.
It then shows the results of the earlier files, the file that it did not send, and the files that it did not try.

For each file, the command prints one result in plain words.
The possible results include a duplicate, a file that is too large, a wrong format, a rate limit, and an expired key.
The command also prints a warning when the key expires in 14 days or less.
The router sends the current expiry with each accepted upload, so the command shows a renewal.
The `status` command shows the profile and the expiry, and it never shows the private key.

The enrolment route is `POST /v1/intake/enrolments`.
It takes no router token, because the invite token gives the authority.
An unknown, used, or expired token gets the same 403 `intake_invite_rejected` response.
The router limits requests with a token that is not valid to 60 in one hour.
In hardware-key mode, an invite needs a security key assertion that binds the display name and the sources.
The router writes the `intake_invite_created` audit event, and then `intake_contributor_enrolled` with the invite ID as the actor.

### Manual keys

The `keygen` and `seal` commands stay available for scripts.
The operator can also enroll a public key directly. See [contributor keys](#contributor-keys).

```bash
memory-router-intake keygen contributor --out ann.pem
```

A contributor seals each file and sends the envelope:

```bash
memory-router-intake seal document.epub --source library --key-id ann-2026 \
  --signing-key ann.pem --intake-public-key <base64> --title "A Document" \
  --meta author="Ann Writer" --meta isbn=978-0-00-000000-0 --out document.hmri
curl --data-binary @document.hmri -H 'Content-Type: application/octet-stream' \
  https://intake.example/v1/intake/sources/library/uploads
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
3. An enrolled key for this source, and a valid signature (403 `contributor_key_rejected`).
   An expired key with a valid signature gets 403 `contributor_key_expired`.
4. The hourly upload limit of the key (429).
5. Decryption with the intake key (400).
6. The file size, the format list of the source, and the magic bytes of the file (413 or 415).
7. The registry of the source (409 for the same content).

The document ID is `upload:<source>:<SHA-256 of the file>`.
A different ISBN or edition of the same title and author is a new edition, and `edition_of` links it.
A new file from the same contributor with the same ISBN replaces the earlier version.
The `supersedes` value names that version.
The router registers the versions of one contributor and edition one at a time, so two concurrent uploads cannot replace the same version.

### Operator upload

The operator can add documents in the console, without the contributor tool.
On the **Documents** page, **Add documents** opens a dialog. The operator selects an upload source and adds one or more files.
If the source has shelves, the operator can select one for the files. The default lets the model select it.
**Select files** opens the file selection, and the operator can also drop files on the form.
The list shows each file before the upload, and the operator can remove files or add more.
For one file, the operator can give a title, an author, and an ISBN.
Without a title, the router uses the title in the file. If the file has none, the file name is the title.

The console sends each file to `POST /admin/intake/sources/{source_id}/uploads`.
The route is an admin route, and it needs the review authority.
The body is the file.
The `X-Intake-Upload` header contains the file name, the SHA-256, the title, and the metadata, as base64url JSON.
In hardware-key mode, each file needs a security key assertion that binds the source ID and the SHA-256 of the file.

The router seals the file to the intake key at once, with `operator@console` as the contributor.
The plaintext is in memory only until then.
The router signs the envelope with a key that it derives from the intake key, so each replica can examine it.
Then the document follows the same states as a contributor upload, and a `manual` source still needs the approve action.
The same limits apply: the formats of the source, `max_bytes`, the type of the bytes, and duplicates.
The `intake_received` audit event names the actor, the source, and the SHA-256.

## Contributor keys

The router keeps the contributor keys in its database.
Thus an enrolment, a renewal, or a revocation needs no file edit and no restart.
Each replica reads the same keys.

The admin API has these routes:

| Route | Action |
| --- | --- |
| `GET /admin/intake/contributors` | Lists the keys with their sources, state, expiry, and uploads. |
| `POST /admin/intake/invites` | Makes a one-time invite: `display_name`, `sources`, and optional `key_days` and `expires_in_hours`. |
| `POST /admin/intake/contributors` | Enrolls a key: `key_id`, `public_key`, `sources`, and an optional `display_name`. |
| `POST /admin/intake/contributors/{key_id}/renew` | Sets the expiry to the lifetime from now. The key does not change. |
| `POST /admin/intake/contributors/{key_id}/revoke` | Stops the key at once. |

A change needs the review authority.
In hardware-key mode, each change needs a security key assertion that binds the action and the key ID.
An enrolment also binds the public key and the sources.
Each change writes an audit event with the actor: `intake_contributor_enrolled`, `intake_contributor_renewed`, or `intake_contributor_revoked`.

### Key lifetime

The router sets the expiry of a key at enrolment.
Thus a database key always has an expiry.
The lifetime is `MEMORY_ROUTER_INTAKE_KEY_DAYS`, with a default of 90 days.
The optional `key_days` value of an upload source replaces it for that source.
For a key with more than one source, the shortest lifetime applies.

An expired key cannot upload.
The response has the code `contributor_key_expired`, so the contributor can ask the operator for a renewal.
The router sends this code only after it checks the signature.
Thus only the holder of the key gets it.
An unknown or revoked key gets `contributor_key_rejected`.

### Revocation and rotation

A revoked key does not come back.
The router keeps its key ID and its public key, and it refuses a new enrolment of either one.
The documents of a revoked key stay in the Intake list, but the router does not convert or publish them.
Remove them, or leave them as a record.

A renewal does not change the key.
After a suspected leak, revoke the key and enroll a new key.
Each key is independent, so a rotation does not affect other contributors.

### Keys in the source file

The `contributors` list of the source file stays valid as a read-only seed.
Thus an install that uses only the file works as before.
A file key has the expiry of its `expires_at` value, or no expiry.
The admin API lists a file key with the origin `file`, but it cannot renew or revoke it.
To change a file key, edit the file and start the router again.
The admin API refuses a key ID or a public key that the file has.

## The pull source

A pull source gets documents from HTTPS origins at scheduled times:

```yaml
sources:
  - id: team-docs
    kind: pull
    adapter: web
    bank: team-docs
    review: auto
    links:
      - https://docs.example.com/start
    sitemaps:
      - https://docs.example.com/sitemap.xml
    schedule: "0 3 * * *"
    credential_file: /secrets/team-docs-token
  - id: runbooks
    kind: pull
    adapter: git
    bank: runbooks
    links:
      - https://git.example.com/ops/runbooks.git
    ref: main
    paths: ["docs/*.md", "*.md"]
    schedule: "30 */6 * * *"
```

| Field | Default | Description |
| --- | --- | --- |
| `adapter` | none | `web` for pages and sitemaps, `git` for one repository. |
| `review` | `auto` | `manual` or `auto`, as for an upload source. |
| `links` | none | `web`: the pages. `git`: the repository URL. HTTPS only, with no user name or password. |
| `sitemaps` | none | `web` only: sitemaps or sitemap indexes. The router follows one level of sitemap index. |
| `ref` | `HEAD` | `git` only: the branch. |
| `paths` | `["*.md"]` | `git` only: the path patterns of the files. |
| `formats` | `txt`, `md`, `html`, `pdf` | The accepted formats. `epub` is also possible. |
| `schedule` | none | A five-field cron expression in UTC. |
| `jitter_seconds` | 300 | A random delay of up to this value after each scheduled time. |
| `max_bytes` | 16 MiB | The size limit of one page or file. |
| `max_items` | 2000 | The size limit of the listing. A larger listing fails. |
| `credential_file` | none | A file that contains the value of the `Authorization` header, for example `Bearer <token>`. |
| `delete_after_runs` | 2 | The number of runs in a row that an item must be missing before the router removes it. |
| `max_shrink_percent` | 50 | If the listing is smaller than the last listing by more than this percent, the run removes nothing. |

### Network access

The fetcher contacts only the origins of `links` and `sitemaps`.
It ignores sitemap entries on other origins.

A sitemap response must have a `urlset` or `sitemapindex` root. Other XML, such as an error page, fails the listing, so the router removes nothing.

The fetcher follows a redirect only to one of these origins, so the credential never goes to another host.
The `git` adapter refuses all redirects and other origins.
Conversion stays offline in its sandbox.

The `git` adapter does a shallow fetch of one ref in a child process.
The child process keeps the repository in memory and cannot write files.
It has CPU, memory, and process limits.
The credential goes to the child process on its standard input.

### Credentials

The router reads the credential from `credential_file` at the start of each run.
Thus a rotated credential takes effect at the next run.
The router does not write the credential to the log, the database, an error message, or the console.
Use a credential with read-only scope.

### Sync

Each run lists the items of the source.
The ID of each document is `pull:<source>:<external ID>`.
The external ID is the page URL or the path of the file in the repository.

The router keeps the version of each item: the ETag and Last-Modified values of a page, or the blob ID of a file.
A run fetches a page with a conditional request and reads only the changed files of a repository.
If the content has the same SHA-256, the run does nothing more.
Thus an unchanged page causes no retain.

A changed item returns to `received`, and the pipeline converts and reviews it again.
Its first retain batch replaces the earlier version in the bank.
The router keeps the file encrypted to the intake key until it publishes the document.
While the pipeline converts or publishes a document, a run does not change it.
The next run registers the change.

If one page fails, the run keeps the last version of that page and continues.
The outcome is then `partial`.

### Deletes

If an item is missing from `delete_after_runs` listings in a row, the router removes it from the bank.
The document changes to `removed`, and the router writes the `intake_removed` audit event.
If the retain of the document in Hindsight is not complete, the router waits for a later run.

A run removes nothing in these cases:

- The listing fails, for example because the site is down or the credential is not valid. The outcome is `failed`.
- The listing is smaller than the last good listing by more than `max_shrink_percent`. The outcome is `partial`.

After a shrunken listing, the router keeps the last good listing as the reference.
To accept a large removal, increase `max_shrink_percent` for one run.

### Schedule

Each replica runs the scheduler.
A run starts only on the replica that gets the lease of the source in the database.
Thus only one run of a source occurs at a time.
A new source runs soon after the router starts.

After a run, the next run is at the next scheduled time plus the jitter.
After a failed run, the router tries again after 5 minutes. Each retry doubles the delay: 10 minutes, then 20 minutes, then 40 minutes.
A retry never occurs later than the next scheduled time.

### Status

`GET /admin/intake/sources` gives the status of each pull source.
The status has the next run, the last run, and the outcome and item counts of the last run.
It also has the last error and the number of documents that wait for review.
`POST /admin/intake/sources/{source_id}/sync` makes a source due at once, and writes the `intake_sync_requested` audit event.

Each run writes `intake_sync_completed` or `intake_sync_failed` to the log.
The metrics are `memory_router_intake_sync_runs_total` and `memory_router_intake_sync_items_total`.

## Conversion

A background task of the router converts each document to plain text.
The task reads the envelope, checks the signature again, and decrypts the file.
The conversion stops if the operator revoked the key, or if the router has no enrolment for it.
An expired key does not stop it, because the key signed the document while it was valid.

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
It converts the envelope again for each publication.

For the review, the router stores the converted text as pages, encrypted to the intake key.
A page of a PDF is a page of the file. In the other formats, a page has about 3,000 characters.
A preview decrypts only the group of 20 pages that it needs, so a large book opens without a new conversion.
The router deletes the pages together with the envelope.
A document of an earlier router version gets its pages when the operator opens it the first time.

The converter also reads the title, the author, and the headings of the file.
The title of an upload header has priority over the title in the file.

The router removes hidden characters from the converted text, as it does for a write and a read.
Examples are zero-width characters, soft hyphens, and control characters. A PDF list bullet without a Unicode value can become a control character.
The scan, the preview, and the bank get the cleaned text.
The `hidden_characters_removed` value of a document gives the number of removed characters, and the console shows it.

## Review

The router divides the text into chunks of not more than 4,000 characters, at paragraph boundaries when possible.
It scans the title and each chunk with the reference profile.
The title becomes the context of each memory, so its findings also count.
Text that a reader cannot see is a blocking `hidden_text` finding.
Examples are PDF text in render mode 3, and EPUB text with the `hidden` attribute, `display: none`, or `visibility: hidden`.

The router stores each finding without the matched text, with the index of its chunk and its page.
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
| `stopping` | An operator removes the document while a worker converts or publishes it. The worker stops. |
| `removing` | The router deletes the document in the background. |
| `removed` | The document is no longer in its pull source, so the router removed it from the bank. |
| `superseded` | A newer version of the same edition replaced the document. |

A `manual` source puts each document in `pending_review`.
An `auto` source approves a document with no blocking finding.
A blocking finding holds a document of an `auto` source in `pending_review`.

A worker claims a document while it converts or publishes it.
A claim that does not change for 15 minutes belongs to a stopped worker.
The router then puts a `converting` document back in `received` and a `publishing` document back in `approved`.
The worker renews its claim after each retain batch, so the router does not take a long publication from a live replica.

### Shelves

A shelf divides one bank, so more banks are not necessary.
The `shelves` value of a source gives each shelf a name and a hint:

```yaml
sources:
  - id: library
    shelves:
      technology: Programming, computers, networks and AI
      game-dev: Making games, game engines and game design
      general: All other books
```

A name has lowercase letters, digits, and hyphens. A source can have 50 shelves.
Each document has one shelf or none.
Each memory of the document gets the Hindsight tag `shelf:<name>`.

A chat model can select the shelf.
To turn this on, set `MEMORY_ROUTER_INTAKE_SHELF_URL` and `MEMORY_ROUTER_INTAKE_SHELF_MODEL`.
`MEMORY_ROUTER_INTAKE_SHELF_KEY_FILE` is the path of a file with the API key, if the endpoint needs one.
The model reads the title and the first 4,000 characters of the document one time, and it can only select a name from the list.
If the answer is not one name of the list, or if the endpoint fails, the document has no shelf. The review continues.
If the safety scan has a blocking finding, the router sends no text to the model.
The router also sends no text of a source without shelves.

The operator can change the shelf at any time.
For a document in the bank, the router changes the tag in the background, without a new publication.

### Documents in other languages

Agents usually ask in one language.
The router can translate a document in a different language to that language.
This step is off by default.
When it is off, the router does not find the language of a document.

To turn it on, set `MEMORY_ROUTER_INTAKE_TRANSLATE_URL` and `MEMORY_ROUTER_INTAKE_TRANSLATE_MODEL`.
The URL is the base URL of an OpenAI-compatible API, for example `https://llm.example/v1`.
`MEMORY_ROUTER_INTAKE_TRANSLATE_KEY_FILE` is the path of a file with the API key, if the endpoint needs one.
`MEMORY_ROUTER_INTAKE_TRANSLATE_LANGUAGE` is the ISO 639-1 code of the target language. The default is `en`.
The URL is HTTPS, or plain HTTP for `localhost`, a private IP address, or a host name without a dot, such as a Compose service. The shelf URL has the same rule.

The translation step sends the text of the document to the model.
Use a model on your own computer, or a provider that can have this text.

The model does two tasks.
First, it reads the start of the text and gives the language as a code.
The review data has this code, and each chunk in the bank gets the tag `lang:<code>`.
Then, if the language is not the target language, the model translates each chunk.
Thus a document in the target language uses one short call.

The optional `translation` value of a source selects what the bank gets:

| Value | Effect |
| --- | --- |
| `both` | The original text and the translation. This is the default. |
| `only` | The translation. |
| `off` | The original text. The router sends no text of this source to the model. |

The safety scan of the original text comes first.
If that scan has a blocking finding, the router sends no text of the document to the model.
The document then waits for review with the finding `translation_skipped`, and an approval publishes the original text only.

The translation runs before the review.
The router removes hidden characters from each answer.
The safety scan then reads the translation.
A blocking finding on the translation holds the document like a finding on the original.
The registry keeps the translation encrypted to the intake key, so the publication does not call the model again.

The reviewer sees the start of the translation and the chunks with findings.
Thus the reviewer approves the text that the bank gets.
The model can change the text, so a hostile document can try to change its translation.
The scan of the translation and the review are the controls for this.
The router sends the model one chat request for each step, with no tools and no access to the memory service.

A document waits for review with the finding `translation_failed` in these conditions:

- The model gives no language code.
- The model gives no text for a chunk.
- The model stops before the end of a chunk.

The router then writes `intake_translation_failed` to the log.
An approval publishes the original text only.

In the bank, the translated chunks are part of the same document.
They come after the original chunks, with the tags `lang:<target>` and `translated`.
The metadata field `intake_translation_of` has the document ID, and `intake_source_language` has the language of the original.
Thus a removal of the document also removes its translation.

Recall across languages depends on the embedding model of the memory service.
A multilingual embedding model finds text in a different language for a query.
A model for one language does not, so use the translation for such a service.

### The same text in a different file

The registry refuses a second upload of the same file.
But the same book can come as a different file: a new download, changed metadata, or an EPUB and a PDF of one edition.
Thus the router also compares the converted text of each upload with the documents of the same bank.
The comparison includes all the sources of the bank.

The router makes two values from the text:

- A hash of the words, without case, spacing, and punctuation. The same hash is an exact text match.
- A similarity sketch: the 256 smallest hashes of the sequences of three words. Two sketches give the estimated share of text that two documents have in common.

The two values use a key that the router derives from the intake key.
The registry stores these values and no document text.
The values of one intake key do not agree with the values of a different intake key.
The router makes the values from the whole text, before it divides the text into chunks.

A match of 50% or more is a `duplicate_text` finding.
The finding names the matched document, its title, and the similarity, and it does not block an approval.
An earlier version of the same document is not a match, because the version chain replaces it.
The comparison applies to uploads, and not to documents of a pull source.
The router stores the values of a document before it compares them.
Thus two workers that review the same text at the same time each find the document of the other.

An `auto` source holds a document for review at a similarity of 90% or more.
The optional `duplicate_hold` value of an upload source changes this limit, from 50 to 100.

The reviewer has three possible actions for a match:

1. Reject the document as a duplicate.
2. Approve the document. The bank then holds the two documents.
3. Approve the document with `replaces`. The document becomes the new version of the matched document.

After the publication of a replacement, the librarian removes the matched document from the bank.
Only a match of the review can be the `replaces` value, and only for a document with no earlier version.
Thus an upload alone does not replace a document of a different contributor.
If the match already has a later version, the answer is `intake_state_conflict`.
This includes a later version that waits for review.
In hardware-key mode, the security key assertion also binds the `replaces` value.

## Publication

The `librarian` principal writes each approved document to the bank of its source, and only to that bank.
Each chunk is one Hindsight document.
Its ID is the document ID, then `#` and the chunk number in five digits.
The metadata field `intake_document` has the document ID.

The tags are `source:`, `contributor:`, `sha256:`, `format:`, and `kind:upload` or `kind:pull`.
The contributor of a pulled document is `librarian`.

The router sends the chunks in batches within the retain limits of the router.
Each chunk replaces the Hindsight document with the same ID.
Hindsight does not accept an asynchronous batch in which two items have the same document ID, so the chunks do not share one.
When a document publishes again with fewer chunks, the router deletes the chunks that the new version does not have.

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

### Extraction mode

By default, Hindsight extracts facts from each chunk with its LLM.
On a small local model, one chunk can take minutes, so one book can take hours.
The intake text is already in chunks of not more than 4,000 characters, so a reference bank does not always need this step.

The optional `extraction` value of a source selects the mode for its bank:

| Value | Effect |
| --- | --- |
| `chunks` | Hindsight stores each chunk as one memory, without an LLM call. |
| `verbatim` | Hindsight stores each chunk as one memory. The LLM adds entities and dates. |
| not set | The bank keeps its own mode. The Hindsight default extracts facts. |

Before a publication, the librarian sets `retain_extraction_mode` on the bank of the source.
It also sets `retain_chunk_size` to 4,000, so that Hindsight keeps each intake chunk as one memory.
Thus the operator does not edit the bank by hand.
The mode is a setting of the bank, so all the sources of one bank must have the same `extraction` value.
If Hindsight does not accept the setting, the document stays in `approved`, and the task tries again.

The modes change what recall finds.
In `chunks` mode, the bank has no extracted facts and no extracted entities.
Recall then finds a chunk by its words and its meaning, and not through entity links.
In `verbatim` mode, the bank has entities and dates, but each chunk still needs one LLM call.
Measured times for each mode are not in this document yet.

### Observations

By default, Hindsight consolidates the new memories of a bank into observations.
This step uses the LLM after each retain, also in `chunks` mode.
On a small local model, the consolidation of one book can take hours, and it delays the retains of agents.

Set `observations: false` on a source to stop this step for its bank.
Set `observations: true` to start it.
Without a value, the bank keeps its own setting.
The librarian sets `enable_observations` on the bank before a publication, together with the extraction mode.
All the sources of one bank must have the same `observations` value.

### Progress

The `published` state means that Hindsight accepted each batch.
It does not mean that Hindsight finished them.
A separate task reads the state of the retain operations from Hindsight.
The `retain` value of a document gives the number of batches, the accepted number, the finished number, and the failed number.
Its `done` value is true when the document has the `published` state and Hindsight finished each operation.
The router then writes the `intake_retained` audit event.

The task reads the progress of one document not more than one time in 15 seconds.
One pass reads a limited number of documents and operations, so a large backlog takes more than one pass.
The task writes `intake_progress_failed` to the log for each failed pass.

### Pacing

One large document can fill the retain queue of Hindsight and delay the retains of agents.
`MEMORY_ROUTER_INTAKE_RETAIN_CONCURRENCY` limits the intake retain operations that Hindsight works on at one time.
With a limit, the librarian sends the next batch only when a slot is free.
The limit applies to each router replica.
The default is `0`, which means no limit.

## Console

The **Documents** page shows each document as a cover with its title, its author, and its state.
The tabs are **Needs you**, **Saved**, **In progress**, **Problems**, and **All**.
The operator can limit the list to a shelf, and search for a title or an author.

An open document shows one page of the text at a time.
The contents, the safety check, the translation, and the technical details are closed until the operator opens them.
A finding with a page has a button that shows this page.

The operator can do these actions:

- Approve a `pending_review` document.
- Reject or remove a document in any state. The console uses the same operation for both.
- Change the title, the author, or the shelf. The memories of a published document keep the title of their publication.

The operator can also select a set of documents.
**Approve** then takes only the documents without a finding, because the operator reads each finding first.

In hardware-key mode, an approval and a removal need a security key assertion.
The assertion binds the action, the document ID, and the SHA-256 of the file.
For a set of 1 to 50 documents, one assertion confirms the full set. See [one assertion for a set of items](hardware-key-console.md#one-assertion-for-a-set-of-items).
An edit needs the console session only.
Each action writes an audit event with the actor.

A document in `publishing` or `published` shows how much of it Hindsight finished.
A `duplicate_text` finding shows the matched document and the similarity.
For such a document, the page also has an **Approve and replace** action for each match.

### Removal

A removal is permanent, and the document leaves the list at once.
The router deletes the envelope and the pages at once. The other steps run in the background:

1. If a worker converts or publishes the document, the worker stops.
2. The router cancels the retain operations that Hindsight did not complete.
3. The router deletes the memories from the bank.
4. If it canceled an operation, the router deletes the memories again after 20 minutes, because an operation that ran can still write.
5. The router deletes each record of the document.

Only the audit events stay. They do not contain the title.
If a step fails, the router tries it again. The page shows the number of removals that are not complete.
During a removal, an upload of the same file gets 409 `intake_removal_in_progress`. After it, the operator can upload the file again.

**Contributors** on the **Access** page shows each key with its state and its expiry.
It shows a warning for a key that expires in 14 days or less, and for an expired key.
The operator can renew or revoke a database key there.
The **Invite** action makes an invite for a new contributor.
The **Documents** page sends files of the operator to an upload source. See [operator upload](#operator-upload).

## Remove a source

Before you remove a source from the file, remove its documents in the console.
The router does not convert or publish a document of a source that the file does not have.
It can remove a published document of such a source, because it stores the bank of each publication.
If the router does not know the bank, the removal gets 409 `intake_source_removed`. To complete the removal, add the source to the file again.

## Limitations

- The `hidden_text` check finds hidden PDF text only by its render mode. A scanned PDF with an OCR text layer usually uses render mode 3, so a review is necessary for it.
- The router scans each batch of 32 chunks separately. The scan does not find a value that spans two batches.
- The router converts files to plain text only. It does not keep the layout, images, or tables.
- A pull source has the `web` and `git` adapters only. A wiki adapter is not available yet.
- The router does not read a file in a repository that is larger than `max_bytes`. The file counts as a failed item, so the router keeps its last version.
- Hindsight processes the retain asynchronously. The `published` state shows that Hindsight accepted all batches, not that it completed them.
