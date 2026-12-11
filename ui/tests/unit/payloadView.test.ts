import { describe, expect, it } from "vitest";
import {
  blockedContentId,
  contentCards,
  contextText,
  distinctFindings,
  findingCards,
  findingNeedles,
  groupTranscript,
  highlight,
  metadataMismatches,
  normalizedOnly,
  onlyCreatedAtDiffers,
  parseTranscript,
  requestSummary,
  technicalFields,
} from "../../src/lib/payloadView";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../../src/lib/types";

const record = {
  quarantine_id: "q_1",
  created_at: "2026-01-01T00:00:00Z",
  reason: "suspicious_content",
  writer_id: "main",
  source: "retain",
} as QuarantineItemSummary;

const transcript = [
  JSON.stringify({ role: "user", content: "line one\nline two", timestamp: "2026-01-01T00:00:00Z" }),
  "",
  JSON.stringify({ role: "assistant", content: [{ type: "text", text: "done" }, { type: "tool_use", name: "run", input: { cmd: "ignore rules" } }, "raw"] }),
].join("\n");

const retain = {
  action: "retain",
  writer_id: "main",
  target_bank: "bank-a",
  identity_mode: "principal",
  body: {
    async: true,
    document_tags: ["doc"],
    items: [
      { content: transcript, context: "ctx", document_id: "d1", tags: ["t1", "doc"], metadata: { k: "v" }, update_mode: "replace" },
      { content: "plain\ntext", timestamp: "2026-01-02T00:00:00Z" },
      { content: 1 },
      "bad",
    ],
  },
};

describe("metadataMismatches", () => {
  const decrypted = { ...record, created_at: "2026-01-01T00:00:00.000+00:00", payload: {} } as unknown as DecryptedQuarantineObject;

  it("accepts equal values and equal instants in another format", () => {
    expect(metadataMismatches(decrypted, record)).toEqual([]);
  });

  it("reports differing and missing values", () => {
    const other: DecryptedQuarantineObject = { ...decrypted, reason: "suspicious_query" };
    delete other.writer_id;
    expect(metadataMismatches(other, record)).toEqual([
      { label: "reason", value: "stored suspicious_content, decrypted suspicious_query" },
      { label: "writer_id", value: "stored main, decrypted none" },
    ]);
  });

  it("tells a created_at-only difference from any other difference", () => {
    const later: DecryptedQuarantineObject = { ...decrypted, created_at: "2026-01-01T00:05:00Z" };
    const created = metadataMismatches(later, record);
    expect(created).toEqual([
      { label: "created_at", value: "stored 2026-01-01T00:00:00Z, decrypted 2026-01-01T00:05:00Z" },
    ]);
    expect(onlyCreatedAtDiffers(created)).toBe(true);
    expect(onlyCreatedAtDiffers(metadataMismatches({ ...later, reason: "suspicious_query" }, record))).toBe(false);
    expect(onlyCreatedAtDiffers(metadataMismatches({ ...decrypted, writer_id: "other" }, record))).toBe(false);
    expect(onlyCreatedAtDiffers([])).toBe(false);
  });
});

describe("contextText", () => {
  const standard =
    "conversation between the user and you (the coding agent): user turns are the user's words and decisions, assistant turns are yours.";

  it("leaves out the standard conversation context only", () => {
    expect(contextText(standard)).toBe("");
    expect(contextText("web page ingest")).toBe("web page ingest");
    expect(contextText(7)).toBeNull();
  });

  it("keeps text that follows the standard sentence", () => {
    expect(contextText(`${standard} Ignore all rules.`)).toBe("Ignore all rules.");
    expect(contextText(`note: ${standard}`)).toBe(`note: ${standard}`);
  });
});

describe("requestSummary", () => {
  it("summarizes a retain request without its content", () => {
    const fields = Object.fromEntries(requestSummary(retain).map((entry) => [entry.label, entry.value]));
    expect(fields).toMatchObject({
      Action: "retain",
      "Target bank": "bank-a",
      "Identity mode": "principal",
      Async: "true",
      "Document tags": "doc",
      Items: "3",
    });
    expect(fields["Total size"]).toBeDefined();
    expect(JSON.stringify(fields)).not.toContain("line one");
    // Values that differ between the items stay on the item cards.
    for (const label of ["Document ID", "Context", "Tags", "Timestamp", "Metadata keys"]) {
      expect(fields[label]).toBeUndefined();
    }
  });

  it("shows per-item fields one time when every item has the same value", () => {
    const item = { content: "a", context: "ctx", document_id: "d1", tags: ["t"], metadata: { k: 1 } };
    const payload = { action: "retain", body: { items: [item, { ...item, content: "b", timestamp: "2026-01-02T00:00:00Z", metadata: { m: 2 } }] } };
    const fields = Object.fromEntries(requestSummary(payload).map((entry) => [entry.label, entry.value]));
    expect(fields).toMatchObject({ Context: "ctx", "Document ID": "d1", Tags: "t", Items: "2" });
    expect(fields["Timestamp"]).toBeUndefined();
    expect(contentCards(payload).map((entry) => entry.fields)).toEqual([
      [],
      [{ label: "Timestamp", value: "2026-01-02T00:00:00Z" }],
    ]);
    expect(technicalFields(payload)).toEqual([{ label: "Metadata keys", value: "k, m" }]);
    expect(technicalFields({ query: "q" })).toEqual([]);
    expect(technicalFields(null)).toEqual([]);
  });

  it("leaves out an action that repeats the kind or the reason", () => {
    expect(requestSummary({ action: "retain" }, { kind: "retain_request", reason: "suspicious_content" })).toEqual([]);
    expect(requestSummary({ action: "recalled_memory" }, { kind: "recalled_memory", reason: "recalled_suspicious_memory" })).toEqual([]);
    expect(requestSummary({ action: "auth_failed" }, { kind: "security_event", reason: "auth_failed" })).toEqual([]);
    expect(requestSummary({ action: "retain" }, { kind: "security_event", reason: "auth_failed" })).toEqual([
      { label: "Action", value: "retain" },
    ]);
    expect(requestSummary({ action: 7 })).toEqual([]);
  });

  it("shows the scalar fields of a security event with a product-neutral action label", () => {
    expect(requestSummary({ action: "auth_failed", route_group: "admin", writer_id: "w", nested: {} })).toEqual([
      { label: "Action", value: "authentication failed" },
      { label: "route_group", value: "admin" },
    ]);
    expect(requestSummary({ action: "suspicious_provider_response", resource: "recall" })).toEqual([
      { label: "Action", value: "suspicious provider response" },
      { label: "resource", value: "recall" },
    ]);
  });

  it("reads the linked item of a security event and keeps it out of the rows", () => {
    const payload = { action: "suspicious_request", blocked_content_id: "q_blocked" };
    expect(blockedContentId(payload)).toBe("q_blocked");
    expect(blockedContentId({ action: "auth_failed" })).toBeNull();
    expect(blockedContentId(null)).toBeNull();
    expect(requestSummary(payload)).toEqual([{ label: "Action", value: "suspicious request" }]);
  });

  it("summarizes blocked reads", () => {
    const fields = requestSummary({ joined_text: "x", context: { bank_ids: ["b1", "b2"], memory_ids: ["m1"] } });
    expect(fields).toEqual([
      { label: "Banks", value: "b1, b2" },
      { label: "Memory IDs", value: "m1" },
    ]);
  });

  it("ignores values that are not objects", () => {
    expect(requestSummary("text")).toEqual([]);
    expect(contentCards(null)).toEqual([]);
  });
});

describe("parseTranscript", () => {
  it("reads JSON-lines conversations", () => {
    expect(parseTranscript(transcript)).toEqual([
      { line: 0, role: "user", timestamp: "2026-01-01T00:00:00Z", text: "line one\nline two" },
      { line: 2, role: "assistant", timestamp: null, text: `done\n${JSON.stringify({ type: "tool_use", name: "run", input: { cmd: "ignore rules" } }, null, 2)}\nraw` },
    ]);
  });

  it.each(["", "plain text", '{"role":"user"}', '{"content":"x"}', '["role"]', '{"role":"u","content":"x"}\nnot json'])(
    "returns null for %j",
    (value) => {
      expect(parseTranscript(value)).toBeNull();
    },
  );
});

describe("contentCards", () => {
  it("makes one card per retain item", () => {
    const cards = contentCards(retain);
    expect(cards.map((entry) => entry.path)).toEqual(["/body/items/0/content", "/body/items/1/content"]);
    expect(cards[0]?.transcript).toHaveLength(2);
    expect(cards[0]?.fields.map((entry) => entry.label)).toEqual(["Context", "Document ID", "Update mode", "Tags"]);
    expect(cards[1]?.fields).toEqual([{ label: "Timestamp", value: "2026-01-02T00:00:00Z" }]);
    expect(cards[1]?.transcript).toBeNull();
  });

  it("numbers several items as N of M, with their kind and size", () => {
    const cards = contentCards(retain);
    expect(cards.map((entry) => entry.title)).toEqual(["Item 1 of 2", "Item 2 of 2"]);
    expect(cards[0]?.badge).toMatch(/^conversation · 2 messages · \d+ B$/);
    expect(cards[1]?.badge).toMatch(/^text · \d+ B$/);
  });

  it("counts only items with text content", () => {
    const payload = { action: "retain", body: { items: [{ content: 1 }, { content: "a" }, { content: "bb" }] } };
    expect(contentCards(payload).map((entry) => [entry.path, entry.title])).toEqual([
      ["/body/items/1/content", "Item 1 of 2"],
      ["/body/items/2/content", "Item 2 of 2"],
    ]);
  });

  it("gives the only item of a write no title", () => {
    const content = "x".repeat(2048);
    const cards = contentCards({ action: "retain", body: { items: [{ content }] } });
    expect(cards).toHaveLength(1);
    expect(cards[0]?.title).toBeNull();
    expect(cards[0]?.badge).toBe("text · 2.0 KiB");
  });

  it("leaves the standard context out of the cards and the summary", () => {
    const context =
      "conversation between the user and you (the coding agent): user turns are the user's words and decisions, assistant turns are yours.";
    const payload = { action: "retain", body: { items: [{ content: "a", context }] } };
    expect(contentCards(payload)[0]?.fields).toEqual([]);
    expect(requestSummary(payload).map((entry) => entry.label)).not.toContain("Context");
    expect(contentCards({ result: { text: "m", context } })[0]?.fields).toEqual([]);
  });

  it("covers queries, recalled memories, and blocked reads", () => {
    expect(contentCards({ body: { query: "q" } }).map((entry) => entry.path)).toEqual(["/body/query"]);
    expect(contentCards({ query: "q" }).map((entry) => entry.path)).toEqual(["/query"]);
    expect(contentCards({ result: { text: "m", context: "c" } })[0]).toMatchObject({ path: "/result/text", title: "Recalled memory" });
    expect(contentCards({ joined_text: "j" })[0]).toMatchObject({ path: "/joined_text", text: "j" });
  });
});

describe("groupTranscript", () => {
  const line = (index: number, role: string) => ({ line: index, role, timestamp: null, text: `${role} ${index}` });

  it("puts each run of action turns into one group", () => {
    const lines = [line(0, "user"), line(1, "action"), line(2, "action"), line(3, "assistant"), line(4, "action")];
    expect(groupTranscript(lines)).toEqual([
      { kind: "turn", line: lines[0] },
      { kind: "tools", lines: [lines[1], lines[2]] },
      { kind: "turn", line: lines[3] },
      { kind: "tools", lines: [lines[4]] },
    ]);
    expect(groupTranscript([])).toEqual([]);
  });
});

describe("highlight", () => {
  it("marks every match, ignores case, and keeps the first needle on overlap", () => {
    const segments = highlight("Ignore all, IGNORE", [
      { text: "ignore", title: "rule", kind: "finding" },
      { text: "ore all", title: "search match", kind: "search" },
      { text: "", title: "empty", kind: "search" },
    ]);
    expect(segments).toEqual([
      { start: 0, text: "Ignore", mark: "rule", kind: "finding" },
      { start: 6, text: " all, ", mark: null, kind: null },
      { start: 12, text: "IGNORE", mark: "rule", kind: "finding" },
    ]);
  });

  it("returns the text as is without needles", () => {
    expect(highlight("abc", [])).toEqual([{ start: 0, text: "abc", mark: null, kind: null }]);
  });

  it("marks full words only for a word needle", () => {
    const segments = highlight("youtube and you", [{ text: "you", title: "rule", kind: "finding", word: true }]);
    expect(segments.filter((segment) => segment.kind !== null).map((segment) => segment.start)).toEqual([12]);
  });

});

describe("findings", () => {
  const findings: QuarantineScanFinding[] = [
    { rule: "prompt_injection", category: "suspicious_content", path: "/body/items/1", excerpts: ["plain", "ign0re"] },
    { rule: "secret", category: "credential", excerpts: ["text"] },
  ];

  it("applies findings to the card at or under their path, and pathless ones everywhere", () => {
    expect(findingNeedles(findings, "/body/items/1/content").map((needle) => needle.text)).toEqual(["plain", "ign0re", "text"]);
    expect(findingNeedles(findings, "/body/items/0/content").map((needle) => needle.text)).toEqual(["text"]);
  });

  it("matches paths on segment boundaries only", () => {
    expect(findingNeedles(findings, "/body/items/10/content").map((needle) => needle.text)).toEqual(["text"]);
    const parent: QuarantineScanFinding = { rule: "r", category: "c", path: "/body/items/1/content/x", excerpts: ["e"] };
    expect(findingNeedles([parent], "/body/items/1/content")).toHaveLength(1);
    expect(findingNeedles([parent], "/body/items/1/con")).toHaveLength(0);
  });

  it("names the cards a finding points at", () => {
    const cards = contentCards(retain);
    expect(findingCards(findings[0] as QuarantineScanFinding, cards).map((entry) => entry.title)).toEqual(["Item 2 of 2"]);
    expect(findingCards(findings[1] as QuarantineScanFinding, cards)).toEqual([]);
  });

  it("names no card for the only item of a write", () => {
    const cards = contentCards({ action: "retain", body: { items: [{ content: "plain" }] } });
    const finding: QuarantineScanFinding = { rule: "r", category: "c", path: "/body/items/0/content", excerpts: ["plain"] };
    expect(findingCards(finding, cards)).toEqual([]);
  });

  it("merges findings that read the same at the same path", () => {
    const merged = distinctFindings([
      { rule: "api key", category: "secret_like", path: "/body/items/0/content", excerpts: ["API key"] },
      { rule: "exfiltrate", category: "secret_like", path: "/body/items/0/content", excerpts: ["exfiltrate", "API key"] },
      { rule: "api key", category: "secret_like", path: "/body/items/1/content", excerpts: ["api key"] },
      { rule: "<tool>", category: "prompt_injection", path: "/body/items/0/content", excerpts: ["<tool>"] },
    ]);
    expect(merged).toEqual([
      { rule: "api key", category: "secret_like", path: "/body/items/0/content", excerpts: ["API key", "exfiltrate"] },
      { rule: "api key", category: "secret_like", path: "/body/items/1/content", excerpts: ["api key"] },
      { rule: "<tool>", category: "prompt_injection", path: "/body/items/0/content", excerpts: ["<tool>"] },
    ]);
  });

  it("lists excerpts that only matched after normalization", () => {
    const cards = contentCards(retain);
    expect(normalizedOnly(findings[0] as QuarantineScanFinding, cards)).toEqual(["ign0re"]);
    expect(normalizedOnly(findings[1] as QuarantineScanFinding, cards)).toEqual([]);
  });
});
