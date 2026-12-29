// Pure rules of the Documents page: which action each document status allows,
// the labels and tones of the statuses, the path of one document, and the
// sync status of the pull sources.

import type { Tone } from "./format";
import { ApiError } from "./http";
import type {
  IntakeActionName,
  IntakeDocument,
  IntakeFinding,
  IntakeMatch,
  IntakeRetain,
  IntakeContributor,
  IntakeContributorAction,
  IntakeContributorState,
  IntakeStatus,
  IntakeSyncCounts,
  IntakeSyncOutcome,
} from "./types";

// The states each action may start from (memory_router/intake_admin.py _FROM).
const ALLOWED_FROM: Record<IntakeActionName, readonly IntakeStatus[]> = {
  approve: ["pending_review"],
  reject: ["pending_review", "failed", "received"],
  remove: [
    "pending_review",
    "failed",
    "received",
    "approved",
    "published",
    "rejected",
    "removing",
  ],
};

const ACTION_ORDER: readonly IntakeActionName[] = ["approve", "reject", "remove"];

// The actions that the router accepts for a document in this status, in button order.
export function allowedIntakeActions(status: IntakeStatus): IntakeActionName[] {
  return ACTION_ORDER.filter((action) => ALLOWED_FROM[action].includes(status));
}

// Reject and remove delete the stored file, so the page asks before each one.
export function needsConfirm(action: IntakeActionName): boolean {
  return action !== "approve";
}

// The status filter of the list. "all" sends no status to the router.
export type IntakeFilter = IntakeStatus | "all";

export const INTAKE_FILTERS: readonly IntakeFilter[] = [
  "pending_review",
  "failed",
  "received",
  "converting",
  "approved",
  "publishing",
  "published",
  "rejected",
  "removed",
  "removing",
  "superseded",
  "all",
];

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
  removing: "removing",
  superseded: "superseded",
};

export const INTAKE_STATUS_TONE: Record<IntakeStatus, Tone> = {
  received: "neutral",
  converting: "neutral",
  pending_review: "brand",
  approved: "ok",
  publishing: "ok",
  published: "ok",
  failed: "warn",
  rejected: "danger",
  removed: "neutral",
  removing: "neutral",
  superseded: "neutral",
};

export function filterLabel(filter: IntakeFilter): string {
  return filter === "all" ? "all statuses" : INTAKE_STATUS_LABEL[filter];
}

export const INTAKE_ACTION_LABEL: Record<IntakeActionName, string> = {
  approve: "Approve",
  reject: "Reject",
  remove: "Remove",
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

// The retain progress of a document in words, or null when the router gives none.
export function retainText(retain: IntakeRetain | null | undefined): string | null {
  if (!retain) return null;
  const failed = retain.failed > 0 ? `, ${retain.failed} failed` : "";
  if (retain.done) return `retain complete${failed}`;
  return `retain ${retain.completed} of ${retain.total}${failed}`;
}

export function retainTone(retain: IntakeRetain): Tone {
  if (retain.failed > 0) return "warn";
  return retain.done ? "ok" : "neutral";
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
