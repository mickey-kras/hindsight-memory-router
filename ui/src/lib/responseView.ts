import type { QuarantineItemSummary, QuarantineScanFinding } from "./types";
import type { Field } from "./payloadView";

// Pure helpers that turn the blocked response of a read into records a reviewer can
// read: one record per memory, entity, graph node, graph edge or table row.
// Everything returned is plain text; the view renders it as text nodes only.

export interface ResponseRecord {
  // RFC 6901 pointer of the record inside payload; scan findings match on it.
  readonly path: string;
  // The list the record comes from, for example "items" or "edges".
  readonly group: string;
  readonly title: string;
  // The main text of the record and its pointer. null for a record of short fields only.
  readonly text: string | null;
  readonly textPath: string | null;
  readonly fields: readonly Field[];
}

export interface ResponseView {
  // "response", "request" or "entry": the part of the payload that the router blocked.
  readonly source: string;
  readonly records: readonly ResponseRecord[];
  // Values outside the lists, for example "total" and "limit".
  readonly summary: readonly Field[];
}

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// The keys that hold the main text of a record, in order of preference.
const TEXT_KEYS = ["text", "content", "body", "markdown", "description", "query", "prompt", "response"] as const;
// The keys that name a record, in order of preference.
const TITLE_KEYS = ["name", "canonical_name", "label", "entityName", "title", "id", "operation_id"] as const;
const SOURCES = ["response", "request", "entry"] as const;
const MAX_DEPTH = 6;
// A field value longer than this is the main text of its record when the record has none.
const LONG_VALUE = 160;

const escapeSegment = (key: string): string => key.replaceAll("~", "~0").replaceAll("/", "~1");

function scalarText(value: unknown): string | null {
  if (typeof value === "string") return value === "" ? null : value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

// Short values of a record as rows. A list of short values is one row; a nested object adds "parent.child" rows.
function fieldRows(value: JsonObject, skip: ReadonlySet<string>, prefix = "", depth = 0): Field[] {
  const rows: Field[] = [];
  for (const [key, entry] of Object.entries(value)) {
    if (prefix === "" && skip.has(key)) continue;
    const label = `${prefix}${key}`;
    const scalar = scalarText(entry);
    if (scalar !== null) rows.push({ label, value: scalar });
    else if (Array.isArray(entry)) {
      const parts = entry.map((part) => scalarText(part) ?? (part === null ? null : JSON.stringify(part))).filter((part): part is string => part !== null);
      if (parts.length > 0) rows.push({ label, value: parts.join(", ") });
    } else if (isObject(entry) && depth < 2) rows.push(...fieldRows(entry, skip, `${label}.`, depth + 1));
    else if (isObject(entry)) rows.push({ label, value: JSON.stringify(entry) });
  }
  return rows;
}

function record(value: JsonObject, path: string, group: string, position: number): ResponseRecord {
  // Graph nodes and edges keep their fields under "data".
  const inner = isObject(value.data) && Object.keys(value).length === 1 ? value.data : value;
  const base = inner === value ? path : `${path}/data`;
  const textKey = TEXT_KEYS.find((key) => typeof inner[key] === "string" && inner[key] !== "");
  const titleKey = TITLE_KEYS.find((key) => typeof inner[key] === "string" && inner[key] !== "");
  const skip = new Set<string>([...(textKey ? [textKey] : []), ...(titleKey ? [titleKey] : [])]);
  let fields = fieldRows(inner, skip);
  let text = textKey ? String(inner[textKey]) : null;
  let textPath = textKey ? `${base}/${escapeSegment(textKey)}` : null;
  if (text === null) {
    const long = fields.find((entry) => entry.value.length > LONG_VALUE && !entry.label.includes("."));
    if (long) {
      text = long.value;
      textPath = `${base}/${escapeSegment(long.label)}`;
      fields = fields.filter((entry) => entry !== long);
    }
  }
  const title = titleKey ? String(inner[titleKey]) : `${group} ${position + 1}`;
  return { path, group, title, text, textPath, fields };
}

// True when the value holds a list of objects, at any depth the view reads.
function hasList(value: unknown, depth = 0): boolean {
  if (depth > MAX_DEPTH) return false;
  if (Array.isArray(value)) return value.some(isObject);
  return isObject(value) && Object.values(value).some((entry) => hasList(entry, depth + 1));
}

function collect(value: unknown, path: string, group: string, out: ResponseRecord[], summary: Field[], depth: number): void {
  if (depth > MAX_DEPTH) return;
  if (Array.isArray(value)) {
    value.forEach((entry, index) => {
      if (isObject(entry)) out.push(record(entry, `${path}/${index}`, group, index));
      else {
        const scalar = scalarText(entry);
        if (scalar !== null) summary.push({ label: `${group} ${index + 1}`, value: scalar });
      }
    });
    return;
  }
  if (!isObject(value)) return;
  for (const [key, entry] of Object.entries(value)) {
    const child = `${path}/${escapeSegment(key)}`;
    const scalar = scalarText(entry);
    if (scalar !== null) summary.push({ label: key, value: scalar });
    else if (Array.isArray(entry) && entry.some(isObject)) collect(entry, child, key, out, summary, depth + 1);
    else if (Array.isArray(entry)) {
      const parts = entry.map(scalarText).filter((part): part is string => part !== null);
      if (parts.length > 0) summary.push({ label: key, value: parts.join(", ") });
    } else if (isObject(entry) && hasList(entry)) collect(entry, child, key, out, summary, depth + 1);
    // An object without a list is one record, for example the profile of a bank.
    else if (isObject(entry)) out.push(record(entry, child, key, 0));
  }
}

// The main text of a response that also holds lists, for example the answer of a reflect
// call above its source memories. Its path is the path of the text, so only a finding
// in that text marks it.
function ownText(root: unknown, source: string): ResponseRecord | null {
  if (!isObject(root)) return null;
  const scalars = Object.fromEntries(Object.entries(root).filter(([, entry]) => scalarText(entry) !== null));
  const made = record(scalars, `/${source}`, source, 0);
  if (made.text === null || made.textPath === null) return null;
  return { ...made, path: made.textPath, title: source };
}

// The blocked part of a payload as records. null when the payload has no such part.
export function responseView(payload: unknown): ResponseView | null {
  if (!isObject(payload)) return null;
  const source = SOURCES.find((key) => isObject(payload[key]) || Array.isArray(payload[key]));
  if (source === undefined) return null;
  const records: ResponseRecord[] = [];
  const summary: Field[] = [];
  const root = payload[source];
  if (isObject(root) && !hasList(root)) {
    // One object without a list, for example a single memory or page: it is the only record.
    records.push(record(root, `/${source}`, source, 0));
  } else {
    collect(root, `/${source}`, source, records, summary, 0);
    const own = ownText(root, source);
    if (own !== null) {
      // The text of the response is a record, so a finding and the search can reach it.
      records.unshift(own);
      const used = new Set([own.title, ...own.fields.map((field) => field.label), ...TEXT_KEYS]);
      return { source, records, summary: summary.filter((field) => !used.has(field.label)) };
    }
  }
  return { source, records, summary };
}

const within = (inner: string, outer: string): boolean => inner === outer || inner.startsWith(`${outer}/`);

function holds(entry: ResponseRecord, excerpt: string): boolean {
  const needle = excerpt.toLowerCase();
  if (needle === "") return false;
  return [entry.title, entry.text ?? "", ...entry.fields.map((field) => field.value)].some((value) => value.toLowerCase().includes(needle));
}

// The text that marks a finding in a record: its excerpts. A split instruction has no
// excerpt in one field, so the words of its rule mark the records that can hold a part of it.
export function findingTerms(finding: QuarantineScanFinding): string[] {
  if (finding.excerpts.length > 0) return finding.excerpts;
  if (finding.category !== "split_instruction") return [];
  return finding.rule.split(/\s+/).filter((word) => word.length >= 3);
}

// The findings that point at a record: by their path, or, without one, by text that the record holds.
export function recordFindings(entry: ResponseRecord, findings: readonly QuarantineScanFinding[]): QuarantineScanFinding[] {
  return findings.filter((finding) =>
    finding.path === undefined
      ? findingTerms(finding).some((term) => holds(entry, term))
      : within(finding.path, entry.path) || within(entry.path, finding.path),
  );
}

export interface FlaggedRecords {
  readonly flagged: readonly ResponseRecord[];
  readonly rest: readonly ResponseRecord[];
}

// The records that a finding points at come first; the reviewer reads them before the rest.
export function splitFlagged(records: readonly ResponseRecord[], findings: readonly QuarantineScanFinding[]): FlaggedRecords {
  const flagged = records.filter((entry) => recordFindings(entry, findings).length > 0);
  const marked = new Set(flagged);
  return { flagged, rest: records.filter((entry) => !marked.has(entry)) };
}

// Before the router stored one item per blocked read, a block also stored a security
// event with the same reason. The event holds the reason only, so the list folds it
// under the blocked content that the router stored at the same time.
// The link between the two is encrypted, so the match is by scope and time. One content
// item folds one event at most: an event without content of its own stays in the list.
const PAIR_WINDOW_MS = 5000;

export function pairedEventIds(items: readonly QuarantineItemSummary[]): Set<string> {
  const paired = new Set<string>();
  const events = items.filter((item) => item.kind === "security_event");
  for (const content of items) {
    if (content.kind !== "blocked_content") continue;
    const at = Date.parse(content.created_at);
    let nearest: QuarantineItemSummary | null = null;
    let distance = PAIR_WINDOW_MS + 1;
    for (const event of events) {
      if (
        paired.has(event.quarantine_id) ||
        event.reason !== content.reason ||
        event.writer_id !== content.writer_id ||
        event.bank_id !== content.bank_id ||
        event.source !== content.source
      ) continue;
      const gap = Math.abs(Date.parse(event.created_at) - at);
      if (gap < distance) {
        nearest = event;
        distance = gap;
      }
    }
    if (nearest !== null) paired.add(nearest.quarantine_id);
  }
  return paired;
}
