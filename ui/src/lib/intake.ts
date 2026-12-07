// Pure rules of the Intake page: which action each document status allows,
// the labels and tones of the statuses, and the path of one document.

import type { Tone } from "./format";
import type { IntakeActionName, IntakeStatus } from "./types";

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
  return `/admin/intake/documents/${segment}${action === undefined ? "" : `/${action}`}`;
}
