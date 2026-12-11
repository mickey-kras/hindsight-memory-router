import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineKind, QuarantineScanFinding } from "./types";
import { formatBytes, plural } from "./format";
import { actionLabel, findingText } from "./reviewText";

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
  // null for the only item of a write: the Content section is its heading.
  readonly title: string | null;
  // Kind and size, for example "conversation · 624 messages · 171.0 KiB". null when nothing is worth a badge.
  readonly badge: string | null;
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
  // True when the needle marks full words only: "you" does not mark a part of "youtube".
  readonly word?: boolean;
}

const WORD_CHAR = /[\p{L}\p{N}_]/u;

const fullWord = (lower: string, start: number, end: number): boolean =>
  !(start > 0 && WORD_CHAR.test(lower[start - 1]!)) && !(end < lower.length && WORD_CHAR.test(lower[end]!));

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
const byteLength = (value: string): number => new TextEncoder().encode(value).length;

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

// True when created_at is the only difference. The router writes a new
// created_at when it blocks a held item again, so this difference is expected.
export function onlyCreatedAtDiffers(mismatches: readonly Field[]): boolean {
  return mismatches.length > 0 && mismatches.every((entry) => entry.label === "created_at");
}

// Default context of conversation captures. It is the same on every item, so the view leaves it out.
const STANDARD_CONTEXT =
  "conversation between the user and you (the coding agent): user turns are the user's words and decisions, assistant turns are yours.";

// The context without the standard sentence. Text after that sentence stays visible.
export function contextText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  return value.startsWith(STANDARD_CONTEXT) ? value.slice(STANDARD_CONTEXT.length).trim() : value;
}

const retainItems = (body: JsonObject): JsonObject[] => (Array.isArray(body.items) ? body.items.filter(isObject) : []);

function itemFields(item: JsonObject): Field[] {
  return present([
    field("Context", contextText(item.context)),
    field("Timestamp", item.timestamp),
    field("Document ID", item.document_id),
    field("Update mode", item.update_mode),
    field("Tags", strings(item.tags).join(", ")),
  ]);
}

const sameField = (a: Field, b: Field): boolean => a.label === b.label && a.value === b.value;

// Per-item fields with the same value on every item: the summary shows them one time.
function sharedItemFields(items: readonly JsonObject[]): Field[] {
  const [first, ...rest] = items.map(itemFields);
  if (first === undefined) return [];
  return first.filter((entry) => rest.every((fields) => fields.some((other) => sameField(entry, other))));
}

function retainSummary(body: JsonObject): Field[] {
  const items = retainItems(body);
  const contents = items.map((item) => text(item.content) ?? "");
  const size = contents.reduce((total, content) => total + byteLength(content), 0);
  return [
    ...present([field("Async", body.async), field("Document tags", strings(body.document_tags).join(", "))]),
    ...sharedItemFields(items),
    ...present([field("Items", items.length), field("Total size", formatBytes(size))]),
  ];
}

// The payload action of each kind that only repeats the kind.
const KIND_ACTION: Partial<Record<QuarantineKind, string>> = {
  retain_request: "retain",
  recall_request: "recall",
  recalled_memory: "recalled_memory",
};

type RecordContext = Pick<QuarantineItemSummary, "kind" | "reason">;

// The action, unless it repeats the kind or the reason that the status line already shows.
function actionField(action: unknown, record: RecordContext | undefined): Field | null {
  if (typeof action !== "string") return null;
  if (record && (action === record.reason || action === KIND_ACTION[record.kind])) return null;
  return field("Action", actionLabel(action));
}

// Request fields worth a glance, without the content itself.
export function requestSummary(payload: unknown, record?: RecordContext): Field[] {
  if (!isObject(payload)) return [];
  const body = isObject(payload.body) ? payload.body : null;
  const context = isObject(payload.context) ? payload.context : null;
  const result = isObject(payload.result) ? payload.result : null;
  const fields = present([
    actionField(payload.action, record),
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

// blocked_content_id is a link in the detail panel, not a row.
const METADATA_SKIPPED_KEYS = new Set(["action", "bank_id", "writer_id", "blocked_content_id"]);

// The ID of the item that holds the content a security event reports, if the event names one.
export function blockedContentId(payload: unknown): string | null {
  return isObject(payload) ? text(payload.blocked_content_id) : null;
}

// Security events carry metadata only: show the rest of the scalar fields.
function metadataFields(payload: JsonObject): Field[] {
  return present(
    Object.entries(payload)
      .filter(([key]) => !METADATA_SKIPPED_KEYS.has(key))
      .map(([key, value]) => field(key, value)),
  );
}

// Fields that rarely matter in a review; the view keeps them in a collapsed section.
export function technicalFields(payload: unknown): Field[] {
  if (!isObject(payload) || !isObject(payload.body)) return [];
  const keys = retainItems(payload.body).flatMap((item) => (isObject(item.metadata) ? Object.keys(item.metadata) : []));
  return present([field("Metadata keys", unique(keys).join(", "))]);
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

export type TranscriptGroup =
  | { readonly kind: "turn"; readonly line: TranscriptLine }
  | { readonly kind: "tools"; readonly lines: readonly TranscriptLine[] };

// Puts each run of consecutive "action" turns (tool calls) into one group.
export function groupTranscript(lines: readonly TranscriptLine[]): TranscriptGroup[] {
  const groups: TranscriptGroup[] = [];
  let run: TranscriptLine[] = [];
  const flush = () => {
    if (run.length > 0) groups.push({ kind: "tools", lines: run });
    run = [];
  };
  for (const line of lines) {
    if (line.role === "action") {
      run.push(line);
    } else {
      flush();
      groups.push({ kind: "turn", line });
    }
  }
  flush();
  return groups;
}

function card(path: string, title: string | null, value: string, fields: Field[], sized = false): ContentCard {
  const transcript = parseTranscript(value);
  const parts = transcript ? ["conversation", plural(transcript.length, "message")] : [];
  if (sized && !transcript) parts.push("text");
  if (sized) parts.push(formatBytes(byteLength(value)));
  return { path, title, badge: parts.length > 0 ? parts.join(" · ") : null, text: value, transcript, fields };
}

// One card per piece of content under review.
export function contentCards(payload: unknown): ContentCard[] {
  if (!isObject(payload)) return [];
  const body = isObject(payload.body) ? payload.body : null;
  const cards: ContentCard[] = [];
  const items = (body && Array.isArray(body.items) ? body.items : [])
    .map((item: unknown, index) => ({ item, index }))
    .filter((entry): entry is { item: JsonObject & { content: string }; index: number } =>
      isObject(entry.item) && typeof entry.item.content === "string",
    );
  // The request summary shows the fields that all items share; a card shows only what differs.
  const shared = body ? sharedItemFields(retainItems(body)) : [];
  items.forEach(({ item, index }, position) => {
    const own = itemFields(item).filter((entry) => !shared.some((other) => sameField(entry, other)));
    const title = items.length === 1 ? null : `Item ${position + 1} of ${items.length}`;
    cards.push(card(`/body/items/${index}/content`, title, item.content, own, true));
  });
  const bodyQuery = text(body?.query);
  const query = bodyQuery ?? text(payload.query);
  if (query !== null) cards.push(card(bodyQuery === null ? "/query" : "/body/query", "Query", query, []));
  const result = isObject(payload.result) ? payload.result : null;
  if (result && typeof result.text === "string") {
    cards.push(
      card("/result/text", "Recalled memory", result.text, present([
        field("Timestamp", result.timestamp),
        field("Context", contextText(result.context)),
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

// One line per reason and place: findings with the same text and path merge, with their excerpts.
export function distinctFindings(findings: readonly QuarantineScanFinding[]): QuarantineScanFinding[] {
  const merged = new Map<string, QuarantineScanFinding>();
  for (const finding of findings) {
    const key = `${findingText(finding)}\u0000${finding.path ?? ""}`;
    const same = merged.get(key);
    merged.set(key, same ? { ...same, excerpts: unique([...same.excerpts, ...finding.excerpts]) } : finding);
  }
  return [...merged.values()];
}

// The titled content cards a finding points at. Empty for a finding without a path,
// and for the only item of a write: there is no other place it can be.
export function findingCards(finding: QuarantineScanFinding, cards: readonly ContentCard[]): ContentCard[] {
  if (finding.path === undefined) return [];
  return cards.filter((entry) => entry.title !== null && appliesTo(finding, entry.path));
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
      if (needle.word && !fullWord(lower, at, at + target.length)) continue;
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

// The DOM id of a content card, for links from a finding to its place in the content.
export function cardAnchor(path: string): string {
  return `content${path.replaceAll("/", "-")}`;
}

export const ELIDED = "[shown under Content]";

// A copy of the decrypted object with the texts that the content cards show replaced
// by a marker, so the raw JSON does not repeat the content.
export function withoutContent(decrypted: DecryptedQuarantineObject): unknown {
  const copy = structuredClone(decrypted);
  for (const entry of contentCards(decrypted.payload)) {
    const keys = entry.path.split("/").slice(1);
    const last = keys.pop();
    let parent: unknown = copy.payload;
    for (const key of keys) parent = isObject(parent) || Array.isArray(parent) ? (parent as JsonObject)[key] : undefined;
    if (last !== undefined && (isObject(parent) || Array.isArray(parent))) (parent as JsonObject)[last] = ELIDED;
  }
  return copy;
}
