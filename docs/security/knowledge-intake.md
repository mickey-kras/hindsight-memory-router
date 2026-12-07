# Knowledge intake

[Documentation](../README.md) | [Repository](../../README.md)

Knowledge intake puts documents, such as books and team docs, into a bank that agents can only read.
This release adds the source configuration, the reference scan profile, and the recall path of an intake bank.
The upload source and the console review list come in later releases.

## Source configuration

Set `MEMORY_ROUTER_INTAKE_SOURCES` to the path of a YAML file:

```yaml
sources:
  - id: friends-books
    kind: upload
    review: manual
    bank: knowledge
    formats: [epub, pdf]
```

Each source has a unique `id`.
The `review` value is `manual` or `auto`.
The `formats` list accepts `txt`, `md`, `epub`, and `pdf`.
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
