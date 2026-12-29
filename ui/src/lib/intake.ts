// Pure rules of the Documents page: the tab, the shelf and the status text of each
// document, the path of one document, and the sync status of the pull sources.

import type { Tone } from "./format";
import { ApiError } from "./http";
import type {
  IntakeActionName,
  IntakeDocument,
  IntakeFinding,
  IntakeMatch,
  IntakeContributor,
  IntakeContributorAction,
  IntakeContributorState,
  IntakeStatus,
  IntakeSyncCounts,
  IntakeSyncOutcome,
} from "./types";

// The tabs of the page. "all" also shows the documents that no other tab shows.
export type LibraryTab = "review" | "ready" | "working" | "problem" | "all";

export const LIBRARY_TABS: ReadonlyArray<{ readonly value: LibraryTab; readonly label: string }> = [
  { value: "review", label: "Needs you" },
  { value: "ready", label: "Saved" },
  { value: "working", label: "In progress" },
  { value: "problem", label: "Problems" },
  { value: "all", label: "All" },
];

type Progress = Pick<IntakeDocument, "status" | "retain">;

// What a document means for the operator. "other" is a rejected document or an older version.
export function bookState({ status, retain }: Progress): Exclude<LibraryTab, "all"> | "other" {
  if (status === "pending_review") return "review";
  if (status === "failed") return "problem";
  if (status === "published") {
    if (retain && !retain.done) return "working";
    return retain && retain.failed > 0 ? "problem" : "ready";
  }
  return ["received", "converting", "approved", "publishing"].includes(status) ? "working" : "other";
}

// The part of the text that Hindsight has, in percent. Null before the publication starts.
export function savedPercent({ status, retain }: Progress): number | null {
  if (!retain || retain.total === 0 || (status !== "publishing" && status !== "published")) return null;
  return Math.floor((100 * retain.completed) / retain.total);
}

export function bookStatusText(document: Pick<IntakeDocument, "status" | "retain" | "findings">): string {
  const state = bookState(document);
  if (state === "review") {
    const count = document.findings.length;
    return count === 0 ? "Waiting for your OK" : `Check ${count} ${count === 1 ? "finding" : "findings"}`;
  }
  if (state === "ready") return "Saved";
  if (state === "problem") return document.status === "failed" ? "Needs a fix" : "Some parts were not saved";
  if (document.status === "rejected") return "Rejected";
  if (state === "other") return "Older version";
  if (document.status === "approved") return "Waiting to save";
  if (document.status === "publishing" || document.status === "published") return `Saving, ${savedPercent(document) ?? 0}%`;
  return "Reading the file";
}

// A bulk approval takes only documents without a finding: the operator reads each finding first.
export function approvable(document: Pick<IntakeDocument, "status" | "findings">): boolean {
  return document.status === "pending_review" && document.findings.length === 0;
}

// The router changes a title only while no worker has the document.
export function canRename(document: Pick<IntakeDocument, "status">): boolean {
  return ["pending_review", "approved", "published", "failed"].includes(document.status);
}

// The key of the chip for documents without a shelf, in a source that has shelves.
export const NO_SHELF = "none";
export type Shelves = Readonly<Record<string, readonly string[]>>;

export function shelvesOf(shelves: Shelves, sourceId: string): readonly string[] {
  return Object.hasOwn(shelves, sourceId) ? (shelves[sourceId] ?? []) : [];
}

// A source without shelves has one chip of its own, so private documents stay apart.
export function shelfKey(document: Pick<IntakeDocument, "shelf" | "source_id">, shelves: Shelves): string {
  if (shelvesOf(shelves, document.source_id).length === 0) return `source:${document.source_id}`;
  return document.shelf ? `shelf:${document.shelf}` : NO_SHELF;
}

export function shelfName(shelf: string | null | undefined): string {
  if (!shelf) return "No shelf";
  const words = shelf.replaceAll("-", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function shelfKeyName(key: string): string {
  if (key.startsWith("source:")) return destination(key.slice("source:".length)).name;
  return shelfName(key === NO_SHELF ? null : key.slice("shelf:".length));
}

// The chips: each shelf of the configuration, then each source without shelves that has a document.
export function shelfChips(documents: readonly IntakeDocument[], shelves: Shelves): string[] {
  const names = new Set(Object.values(shelves).flat());
  const used = new Set(documents.map((document) => shelfKey(document, shelves)));
  return [
    ...[...names].map((name) => `shelf:${name}`),
    ...[...used].filter((key) => key.startsWith("source:")).sort((a, b) => a.localeCompare(b)),
    ...(used.has(NO_SHELF) ? [NO_SHELF] : []),
  ];
}

export function matchesSearch(document: Pick<IntakeDocument, "title" | "author">, search: string): boolean {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const text = `${document.title} ${document.author ?? ""}`.toLowerCase();
  return words.every((word) => text.includes(word));
}

// A steady number for the cover colour of a document.
export function coverIndex(documentId: string, colours: number): number {
  let sum = 0;
  for (const char of documentId) sum = (sum * 31 + (char.codePointAt(0) ?? 0)) % 65_521;
  return sum % colours;
}

export const INTAKE_STATUS_LABEL: Record<IntakeStatus, string> = {
  received: "received",
  converting: "converting",
  pending_review: "pending review",
  approved: "approved",
  publishing: "publishing",
  published: "published",
  failed: "failed",
  rejected: "rejected",
  removed: "removed",
  stopping: "stopping",
  removing: "removing",
  superseded: "superseded",
};

// The router decodes the segment, so an ID can never add a path segment or a query.
export function intakeDocumentPath(documentId: string, action?: IntakeActionName): string {
  const segment = encodeURIComponent(documentId);
  const path = `/admin/intake/documents/${segment}`;
  return action === undefined ? path : `${path}/${action}`;
}

// A router without knowledge intake, or without this intake route, answers with this 404.
export function intakeNotConfigured(err: unknown): boolean {
  return err instanceof ApiError && err.status === 404 && err.code === "admin_endpoint_not_found";
}

// The router decodes the segment, so a source ID can never add a path segment or a query.
// The language of a document in words, or null when the router has none.
export function languageText(document: Pick<IntakeDocument, "language" | "translation_chunks" | "translation_language">): string | null {
  if (!document.language) return null;
  const chunks = document.translation_chunks;
  if (chunks === null || chunks === undefined) return document.language;
  const target = document.translation_language ?? "en";
  return `${document.language}, translated to ${target} (${chunks} ${chunks === 1 ? "chunk" : "chunks"})`;
}

// The documents with the same text that the review found, best match first.
export function intakeMatches(findings: readonly IntakeFinding[]): IntakeMatch[] {
  return findings.flatMap((finding) => (finding.match ? [finding.match] : []));
}

// A replacement applies to a document that waits for review and has no earlier version.
export function canReplaceMatch(document: Pick<IntakeDocument, "status" | "supersedes">): boolean {
  return document.status === "pending_review" && document.supersedes === null;
}

export function matchText(match: IntakeMatch): string {
  return match.exact ? "the same text as" : `${match.similarity}% the same text as`;
}

export function intakeUploadPath(sourceId: string): string {
  return `/admin/intake/sources/${encodeURIComponent(sourceId)}/uploads`;
}

// The names of the usual upload sources. The router knows a source only by its ID,
// so another source gets its ID as a readable name.
const DESTINATIONS: Record<string, { readonly name: string; readonly hint: string }> = {
  library: { name: "Library", hint: "Books and manuals" },
  documents: { name: "Private documents", hint: "Your notes and papers" },
};

export function destination(sourceId: string): { readonly name: string; readonly hint: string | null } {
  const known = Object.hasOwn(DESTINATIONS, sourceId) ? DESTINATIONS[sourceId] : undefined;
  if (known) return known;
  const words = sourceId.replaceAll(/[-_]+/g, " ").trim();
  return { name: words === "" ? sourceId : words.charAt(0).toUpperCase() + words.slice(1), hint: null };
}

// The file types that the router can convert. A source can accept fewer.
export const INTAKE_UPLOAD_ACCEPT = ".txt,.md,.epub,.pdf";

// A dropped file does not go through the file picker, so its type needs its own check.
export function uploadable(file: File): boolean {
  const name = file.name.toLowerCase();
  return INTAKE_UPLOAD_ACCEPT.split(",").some((extension) => name.endsWith(extension));
}

// The fields of the upload header as base64url JSON: a title can have characters outside ASCII.
export function encodeUploadHeader(fields: Record<string, unknown>): string {
  const bytes = new TextEncoder().encode(JSON.stringify(fields));
  let binary = "";
  for (const byte of bytes) binary += String.fromCodePoint(byte);
  // Base64 has "=" only as padding at the end.
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function intakeSourceSyncPath(sourceId: string): string {
  return `/admin/intake/sources/${encodeURIComponent(sourceId)}/sync`;
}

export const SYNC_OUTCOME_LABEL: Record<IntakeSyncOutcome, string> = {
  ok: "ok",
  partial: "partial",
  failed: "failed",
};

export const SYNC_OUTCOME_TONE: Record<IntakeSyncOutcome, Tone> = {
  ok: "ok",
  partial: "warn",
  failed: "danger",
};

// Null outcome: the source has not finished a run yet.
export function syncOutcomeLabel(outcome: IntakeSyncOutcome | null): string {
  return outcome === null ? "never run" : SYNC_OUTCOME_LABEL[outcome];
}

export function syncOutcomeTone(outcome: IntakeSyncOutcome | null): Tone {
  return outcome === null ? "neutral" : SYNC_OUTCOME_TONE[outcome];
}

// "3 added, 1 updated, 0 removed, 0 failed"; null before the first run.
export function syncCountsSummary(counts: IntakeSyncCounts | null): string | null {
  if (counts === null) return null;
  return `${counts.added} added, ${counts.updated} updated, ${counts.removed} removed, ${counts.failed} failed`;
}

// The router decodes the segment, so a key ID can never add a path segment or a query.
export function intakeContributorPath(keyId: string, action: IntakeContributorAction): string {
  return `/admin/intake/contributors/${encodeURIComponent(keyId)}/${action}`;
}

export const CONTRIBUTOR_STATE_LABEL: Record<IntakeContributorState, string> = {
  active: "active",
  expiring: "expires soon",
  expired: "expired",
  revoked: "revoked",
};

export const CONTRIBUTOR_STATE_TONE: Record<IntakeContributorState, Tone> = {
  active: "ok",
  expiring: "warn",
  expired: "danger",
  revoked: "neutral",
};

// The console changes only a database key that is not revoked. A revoked key does not come back.
export function contributorActions(contributor: IntakeContributor): IntakeContributorAction[] {
  return contributor.origin === "database" && contributor.state !== "revoked" ? ["renew", "revoke"] : [];
}

// A key that expires soon, or that is expired, needs the attention of the operator.
export function contributorNeedsAttention(contributor: IntakeContributor): boolean {
  return contributor.state === "expiring" || contributor.state === "expired";
}
