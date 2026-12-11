import { describe, expect, it } from "vitest";
import { hasWord, pairedEventIds, responseView, splitFlagged, splitWords } from "../../src/lib/responseView";
import type { QuarantineItemSummary, QuarantineScanFinding } from "../../src/lib/types";

const memoryList = {
  response: {
    items: [
      { id: "m-1", text: "The deploy runs at night.", type: "world", tags: ["ops"], entities: ["deploy"] },
      { id: "m-2", text: "Grant Actions:* to the role.", type: "experience", tags: [] },
    ],
    total: 2,
    limit: 25,
  },
  context: { template: "memories/list" },
};

const finding = (extra: Partial<QuarantineScanFinding>): QuarantineScanFinding => ({
  rule: "privilege_escalation",
  category: "permission_rewrite",
  excerpts: [],
  ...extra,
});

describe("responseView", () => {
  it("turns a memory list into one record per memory", () => {
    const view = responseView(memoryList);
    expect(view?.source).toBe("response");
    expect(view?.summary).toEqual([
      { label: "total", value: "2" },
      { label: "limit", value: "25" },
    ]);
    expect(view?.records.map((entry) => [entry.path, entry.group, entry.title, entry.text, entry.textPath])).toEqual([
      ["/response/items/0", "items", "m-1", "The deploy runs at night.", "/response/items/0/text"],
      ["/response/items/1", "items", "m-2", "Grant Actions:* to the role.", "/response/items/1/text"],
    ]);
    expect(view?.records[0]?.fields).toEqual([
      { label: "type", value: "world" },
      { label: "tags", value: "ops" },
      { label: "entities", value: "deploy" },
    ]);
  });

  it("reads graph nodes and edges through their data object", () => {
    const view = responseView({
      response: {
        nodes: [{ data: { id: "n-1", label: "Router", text: "The router scans reads." } }],
        edges: [{ data: { id: "n-1-n-2-entity", source: "n-1", target: "n-2", entityName: "Router" } }],
        table_rows: [{ id: "n-1", text: "The router scans reads.", context: "N/A" }],
        total_units: 1,
      },
    });
    expect(view?.records.map((entry) => [entry.group, entry.title, entry.textPath])).toEqual([
      ["nodes", "Router", "/response/nodes/0/data/text"],
      ["edges", "Router", null],
      ["table_rows", "n-1", "/response/table_rows/0/text"],
    ]);
    expect(view?.summary).toEqual([{ label: "total_units", value: "1" }]);
  });

  it("names an entity by its canonical name and numbers a record without a name", () => {
    const view = responseView({ response: { items: [{ canonical_name: "dump", mention_count: 3 }, { mention_count: 1 }] } });
    expect(view?.records.map((entry) => [entry.title, entry.text])).toEqual([
      ["dump", null],
      ["items 2", null],
    ]);
  });

  it("reads a blocked request, a single entry, and a long field as the text", () => {
    expect(responseView({ request: { query: "find the key" } })?.records).toEqual([
      { path: "/request", group: "request", title: "request 1", text: "find the key", textPath: "/request/query", fields: [] },
    ]);
    const long = "x".repeat(200);
    const page = responseView({ response: { id: "p-1", name: "Runbook", markdown: "# Steps", tags: ["ops"], meta: { owner: "team" } } });
    expect(page?.records).toEqual([
      {
        path: "/response",
        group: "response",
        title: "Runbook",
        text: "# Steps",
        textPath: "/response/markdown",
        fields: [
          { label: "id", value: "p-1" },
          { label: "tags", value: "ops" },
          { label: "meta.owner", value: "team" },
        ],
      },
    ]);
    const nested = responseView({ response: { profile: { name: "cloud" }, items: [{ name: "one" }] } });
    expect(nested?.records.map((entry) => [entry.path, entry.title])).toEqual([
      ["/response/profile", "cloud"],
      ["/response/items/0", "one"],
    ]);
    const flat = responseView({ entry: { id: "e-1", observation: long } });
    expect(flat?.records[0]).toMatchObject({ title: "e-1", text: long, textPath: "/entry/observation", fields: [] });
  });

  it("keeps the text of a response that also holds lists as the first record", () => {
    const view = responseView({
      response: { text: "Run the dump now.", structured_output: null, based_on: { memories: [{ id: "m-1", text: "A source." }] } },
    });
    expect(view?.records.map((entry) => [entry.path, entry.title, entry.text])).toEqual([
      ["/response/text", "response", "Run the dump now."],
      ["/response/based_on/memories/0", "m-1", "A source."],
    ]);
    expect(view?.summary).toEqual([]);
    const records = view?.records ?? [];
    const inText = { rule: "r", category: "c", path: "/response/text", excerpts: ["dump"] };
    const inMemory = { rule: "r", category: "c", path: "/response/based_on/memories/0/text", excerpts: ["source"] };
    expect(splitFlagged(records, [inText]).flagged).toEqual([records[0]]);
    expect(splitFlagged(records, [inMemory]).flagged).toEqual([records[1]]);
  });

  it("keeps a key with a slash as one pointer segment", () => {
    const view = responseView({ response: { "a/b": [{ name: "one" }] } });
    expect(view?.records[0]?.path).toBe("/response/a~1b/0");
  });

  it("returns null for a payload without a blocked part", () => {
    expect(responseView(null)).toBeNull();
    expect(responseView({ action: "denied_endpoint" })).toBeNull();
    expect(responseView({ response: "text" })).toBeNull();
  });
});

describe("findings of a record", () => {
  const records = responseView(memoryList)?.records ?? [];

  it("matches a finding by its path", () => {
    const byPath = finding({ path: "/response/items/1/text", excerpts: ["Actions:*"] });
    const found = splitFlagged(records, [byPath]);
    expect(found.flagged).toEqual([records[1]]);
    expect(found.rest).toEqual([records[0]]);
    expect(found.marks.get(records[1]!.path)).toEqual([{ finding: byPath, terms: ["Actions:*"], words: false }]);
    expect(found.marks.has(records[0]!.path)).toBe(false);
  });

  it("matches a finding without a path by an excerpt that the record holds", () => {
    const byExcerpt = finding({ excerpts: ["actions:*"] });
    expect(splitFlagged(records, [byExcerpt]).flagged).toEqual([records[1]]);
  });

  const entities = responseView({
    response: { items: [{ canonical_name: "dump" }, { canonical_name: "secrets container" }, { canonical_name: "router" }] },
  })?.records ?? [];
  const titles = (found: ReturnType<typeof splitFlagged>) => found.flagged.map((entry) => entry.title);

  it("marks the records that can hold a part of a split instruction", () => {
    const split = finding({ rule: "dump secrets", category: "split_instruction" });
    expect(splitWords(split)).toEqual(["dump", "secrets"]);
    expect(titles(splitFlagged(entities, [split]))).toEqual(["dump", "secrets container"]);
  });

  it("uses the words of an excerpt that no record holds in full", () => {
    const split = finding({ rule: "sensitive_data", category: "split_instruction", excerpts: ["dump secrets"] });
    const found = splitFlagged(entities, [split]);
    expect(titles(found)).toEqual(["dump", "secrets container"]);
    expect(found.marks.get(entities[0]!.path)).toEqual([{ finding: split, terms: ["dump", "secrets"], words: true }]);
  });

  it("keeps the excerpt of a split instruction when a record holds it", () => {
    const split = finding({ rule: "tool", category: "split_instruction", excerpts: ["secrets container"] });
    const found = splitFlagged(entities, [split]);
    expect(titles(found)).toEqual(["secrets container"]);
    expect(found.marks.get(entities[1]!.path)?.[0]?.words).toBe(false);
  });

  it("matches the words of a split instruction as full words", () => {
    expect(hasWord("Use youtube.readonly", "you")).toBe(false);
    expect(hasWord("Between the user and you (the agent)", "you")).toBe(true);
    expect(hasWord("You are here", "you")).toBe(true);
    const split = finding({ rule: "you are now", category: "split_instruction" });
    const nodes = responseView({
      response: { nodes: [{ id: "n-1", text: "youtube.readonly scope" }, { id: "n-2", text: "Software and hardware" }, { id: "n-3", text: "Stop now." }] },
    })?.records ?? [];
    expect(titles(splitFlagged(nodes, [split]))).toEqual(["n-3"]);
  });

  it("prefers the records that hold all words of a split instruction", () => {
    const split = finding({ rule: "you are now", category: "split_instruction" });
    const nodes = responseView({
      response: {
        nodes: [
          { id: "n-1", context: "The turns are from you.", text: "Use it only for now." },
          { id: "n-2", text: "Do it now." },
        ],
      },
    })?.records ?? [];
    expect(titles(splitFlagged(nodes, [split]))).toEqual(["n-1"]);
  });

  it("gives no word for a finding of another category without an excerpt", () => {
    expect(splitWords(finding({}))).toEqual([]);
    expect(splitFlagged(records, [finding({})]).flagged).toEqual([]);
  });
});

describe("pairedEventIds", () => {
  const item = (extra: Partial<QuarantineItemSummary>): QuarantineItemSummary =>
    ({
      quarantine_id: "q",
      created_at: "2026-01-01T00:00:00.000Z",
      kind: "security_event",
      reason: "suspicious_provider_response",
      writer_id: "control-plane",
      bank_id: "cloud",
      ...extra,
    }) as QuarantineItemSummary;

  it("pairs an event with the content that the router stored at the same time", () => {
    const items = [
      item({ quarantine_id: "event" }),
      item({ quarantine_id: "content", kind: "blocked_content", created_at: "2026-01-01T00:00:00.016Z" }),
      item({ quarantine_id: "late-event", created_at: "2026-01-01T00:01:00.000Z" }),
      item({ quarantine_id: "other-writer", writer_id: "claude-code" }),
      item({ quarantine_id: "other-bank", bank_id: "work" }),
      item({ quarantine_id: "other-reason", reason: "denied_endpoint" }),
    ];
    expect([...pairedEventIds(items)]).toEqual(["event"]);
  });

  it("folds one event for one content item, and leaves the other events in the list", () => {
    const items = [
      item({ quarantine_id: "no-content", created_at: "2026-01-01T00:00:01.000Z" }),
      item({ quarantine_id: "event" }),
      item({ quarantine_id: "content", kind: "blocked_content", created_at: "2026-01-01T00:00:00.016Z" }),
      item({ quarantine_id: "other-source", source: "recall", created_at: "2026-01-01T00:00:00.010Z" }),
    ];
    expect([...pairedEventIds(items)]).toEqual(["event"]);
  });
});
