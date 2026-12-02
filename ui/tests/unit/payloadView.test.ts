import { describe, expect, it } from "vitest";
import {
  contentCards,
  findingNeedles,
  highlight,
  metadataMismatches,
  normalizedOnly,
  parseTranscript,
  requestSummary,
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
});

describe("requestSummary", () => {
  it("summarizes a retain request without its content", () => {
    const fields = Object.fromEntries(requestSummary(retain).map((entry) => [entry.label, entry.value]));
    expect(fields).toMatchObject({
      Action: "retain",
      "Target bank": "bank-a",
      "Identity mode": "principal",
      "Document ID": "d1",
      Async: "true",
      Tags: "doc, t1",
      "Metadata keys": "k",
      Items: "3",
    });
    expect(fields["Total size"]).toBeDefined();
    expect(JSON.stringify(fields)).not.toContain("line one");
  });

  it("shows the scalar fields of a security event", () => {
    expect(requestSummary({ action: "auth_failed", route_group: "admin", writer_id: "w", nested: {} })).toEqual([
      { label: "Action", value: "auth_failed" },
      { label: "route_group", value: "admin" },
    ]);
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
    expect(cards[0]?.fields.map((entry) => entry.label)).toEqual([
      "Context",
      "Document ID",
      "Update mode",
      "Tags",
      "Metadata keys",
    ]);
    expect(cards[1]?.transcript).toBeNull();
  });

  it("covers queries, recalled memories, and blocked reads", () => {
    expect(contentCards({ body: { query: "q" } }).map((entry) => entry.path)).toEqual(["/body/query"]);
    expect(contentCards({ query: "q" }).map((entry) => entry.path)).toEqual(["/query"]);
    expect(contentCards({ result: { text: "m", context: "c" } })[0]).toMatchObject({ path: "/result/text", title: "Recalled memory" });
    expect(contentCards({ joined_text: "j" })[0]).toMatchObject({ path: "/joined_text", text: "j" });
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

  it("lists excerpts that only matched after normalization", () => {
    const cards = contentCards(retain);
    expect(normalizedOnly(findings[0] as QuarantineScanFinding, cards)).toEqual(["ign0re"]);
    expect(normalizedOnly(findings[1] as QuarantineScanFinding, cards)).toEqual([]);
  });
});
