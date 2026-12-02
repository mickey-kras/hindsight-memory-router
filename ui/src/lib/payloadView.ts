import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "./types";
import { formatBytes } from "./format";

// Pure helpers that turn a decrypted object into reviewer-facing parts.
// Everything returned is plain text; the view renders it as text nodes only.

export interface Field {
  readonly label: string;
  readonly value: string;
}

export interface TranscriptLine {
  // Line number in the source text.
  readonly line: number;
  readonly role: string;
  readonly timestamp: string | null;
  readonly text: string;
}

export interface ContentCard {
  // RFC 6901 pointer of the text inside payload; scan findings match on it.
  readonly path: string;
  readonly title: string;
  readonly text: string;
  readonly transcript: readonly TranscriptLine[] | null;
  readonly fields: readonly Field[];
}

export interface Segment {
  readonly start: number;
  readonly text: string;
  // null for plain text, otherwise the tooltip of the highlight.
  readonly mark: string | null;
  readonly kind: "finding" | "search" | null;
}

export interface Needle {
  readonly text: string;
  readonly title: string;
  readonly kind: "finding" | "search";
}

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown): string | null => (typeof value === "string" ? value : null);
const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];

function field(label: string, value: unknown): Field | null {
  if (typeof value === "string" && value !== "") return { label, value };
  if (typeof value === "number" || typeof value === "boolean") return { label, value: String(value) };
  return null;
}

const present = (fields: Array<Field | null>): Field[] => fields.filter((entry): entry is Field => entry !== null);
const unique = (values: string[]): string[] => [...new Set(values)];

const METADATA_KEYS = ["quarantine_id", "created_at", "reason", "writer_id", "source"] as const;

// Decrypted values that disagree with the stored metadata. Empty when they match.
export function metadataMismatches(decrypted: DecryptedQuarantineObject, record: QuarantineItemSummary): Field[] {
  return METADATA_KEYS.flatMap((key) => {
    const inside = decrypted[key] ?? null;
    const stored = record[key] ?? null;
    if (inside === stored) return [];
    if (key === "created_at" && inside && stored && Date.parse(inside) === Date.parse(stored)) return [];
    return [{ label: key, value: `stored ${stored ?? "none"}, decrypted ${inside ?? "none"}` }];
  });
}

function retainSummary(body: JsonObject): Field[] {
  const items = Array.isArray(body.items) ? body.items.filter(isObject) : [];
  const contents = items.map((item) => text(item.content) ?? "");
  const tags = unique([...strings(body.document_tags), ...items.flatMap((item) => strings(item.tags))]);
  const metadataKeys = unique(items.flatMap((item) => (isObject(item.metadata) ? Object.keys(item.metadata) : [])));
  const documents = unique(items.map((item) => text(item.document_id)).filter((id): id is string => id !== null));
  const size = contents.reduce((total, content) => total + new TextEncoder().encode(content).length, 0);
  return present([
    field("Document ID", documents.join(", ")),
    field("Async", body.async),
    field("Tags", tags.join(", ")),
    field("Metadata keys", metadataKeys.join(", ")),
    field("Items", items.length),
    field("Total size", formatBytes(size)),
  ]);
}

// Request fields worth a glance, without the content itself.
export function requestSummary(payload: unknown): Field[] {
  if (!isObject(payload)) return [];
  const body = isObject(payload.body) ? payload.body : null;
  const context = isObject(payload.context) ? payload.context : null;
  const result = isObject(payload.result) ? payload.result : null;
  const fields = present([
    field("Action", payload.action),
    field("Target bank", payload.target_bank ?? payload.bank_id),
    field("Identity mode", payload.identity_mode),
    field("Memory ID", result?.id),
    field("Banks", context ? strings(context.bank_ids).join(", ") : null),
    field("Memory IDs", context ? strings(context.memory_ids).join(", ") : null),
    field("Budget", body?.budget ?? payload.budget),
  ]);
  if (payload.action === "retain" && body) fields.push(...retainSummary(body));
  if (!body && !result && !context && !("joined_text" in payload)) fields.push(...metadataFields(payload));
  return fields;
}

const METADATA_SKIPPED_KEYS = new Set(["action", "bank_id", "writer_id"]);

// Security events carry metadata only: show the rest of the scalar fields.
function metadataFields(payload: JsonObject): Field[] {
  return present(
    Object.entries(payload)
      .filter(([key]) => !METADATA_SKIPPED_KEYS.has(key))
      .map(([key, value]) => field(key, value)),
  );
}

// Text blocks show their text. Other blocks (tool_use, tool_result, ...) show as JSON so no content is hidden.
function blockText(block: unknown): string {
  if (typeof block === "string") return block;
  if (isObject(block) && block.type === "text" && typeof block.text === "string") return block.text;
  return JSON.stringify(block, null, 2);
}

// Reads JSON-lines conversations ({"role", "content", "timestamp"} per line). null for other text.
export function parseTranscript(value: string): TranscriptLine[] | null {
  const lines = value
    .split("\n")
    .map((source, line) => ({ source, line }))
    .filter(({ source }) => source.trim() !== "");
  if (lines.length === 0) return null;
  const parsed: TranscriptLine[] = [];
  for (const { source, line } of lines) {
    let entry: unknown;
    try {
      entry = JSON.parse(source);
    } catch {
      return null;
    }
    if (!isObject(entry) || typeof entry.role !== "string") return null;
    const content = entry.content;
    let body: string;
    if (typeof content === "string") body = content;
    else if (Array.isArray(content)) body = content.map(blockText).join("\n");
    else return null;
    parsed.push({ line, role: entry.role, timestamp: text(entry.timestamp), text: body });
  }
  return parsed;
}

function card(path: string, title: string, value: string, fields: Field[]): ContentCard {
  return { path, title, text: value, transcript: parseTranscript(value), fields };
}

// One card per piece of content under review.
export function contentCards(payload: unknown): ContentCard[] {
  if (!isObject(payload)) return [];
  const body = isObject(payload.body) ? payload.body : null;
  const cards: ContentCard[] = [];
  const items = body && Array.isArray(body.items) ? body.items : [];
  items.forEach((item, index) => {
    if (!isObject(item) || typeof item.content !== "string") return;
    const metadata = isObject(item.metadata) ? Object.keys(item.metadata).join(", ") : null;
    cards.push(
      card(`/body/items/${index}/content`, `Item ${index + 1}`, item.content, present([
        field("Context", item.context),
        field("Timestamp", item.timestamp),
        field("Document ID", item.document_id),
        field("Update mode", item.update_mode),
        field("Tags", strings(item.tags).join(", ")),
        field("Metadata keys", metadata),
      ])),
    );
  });
  const bodyQuery = text(body?.query);
  const query = bodyQuery ?? text(payload.query);
  if (query !== null) cards.push(card(bodyQuery === null ? "/query" : "/body/query", "Query", query, []));
  const result = isObject(payload.result) ? payload.result : null;
  if (result && typeof result.text === "string") {
    cards.push(
      card("/result/text", "Recalled memory", result.text, present([
        field("Timestamp", result.timestamp),
        field("Context", result.context),
      ])),
    );
  }
  const joined = text(payload.joined_text);
  if (joined !== null) cards.push(card("/joined_text", "Joined text under review", joined, []));
  return cards;
}

// True when one pointer equals or contains the other, compared on RFC 6901 segment boundaries.
const within = (inner: string, outer: string): boolean => inner === outer || inner.startsWith(`${outer}/`);

function appliesTo(finding: QuarantineScanFinding, path: string): boolean {
  return finding.path === undefined || within(path, finding.path) || within(finding.path, path);
}

export function findingNeedles(findings: readonly QuarantineScanFinding[], path: string): Needle[] {
  return findings
    .filter((finding) => appliesTo(finding, path))
    .flatMap((finding) =>
      finding.excerpts.map((excerpt) => ({ text: excerpt, title: `${finding.rule} (${finding.category})`, kind: "finding" as const })),
    );
}

// Excerpts not found literally in any card: the scanner matched them after normalization.
export function normalizedOnly(finding: QuarantineScanFinding, cards: readonly ContentCard[]): string[] {
  return finding.excerpts.filter(
    (excerpt) =>
      !cards.some((entry) => appliesTo(finding, entry.path) && entry.text.toLowerCase().includes(excerpt.toLowerCase())),
  );
}

// Splits text into plain and highlighted runs. Matching ignores case; the first needle wins on overlap.
export function highlight(value: string, needles: readonly Needle[]): Segment[] {
  const lower = value.toLowerCase();
  const ranges: Array<{ start: number; end: number; needle: Needle }> = [];
  for (const needle of needles) {
    const target = needle.text.toLowerCase();
    if (target === "") continue;
    for (let at = lower.indexOf(target); at !== -1; at = lower.indexOf(target, at + target.length)) {
      ranges.push({ start: at, end: at + target.length, needle });
    }
  }
  ranges.sort((a, b) => a.start - b.start);
  const segments: Segment[] = [];
  let cursor = 0;
  for (const range of ranges) {
    if (range.start < cursor) continue;
    if (range.start > cursor) segments.push({ start: cursor, text: value.slice(cursor, range.start), mark: null, kind: null });
    segments.push({ start: range.start, text: value.slice(range.start, range.end), mark: range.needle.title, kind: range.needle.kind });
    cursor = range.end;
  }
  if (cursor < value.length) segments.push({ start: cursor, text: value.slice(cursor), mark: null, kind: null });
  return segments;
}
