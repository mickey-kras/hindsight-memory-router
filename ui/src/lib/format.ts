import type {
  CapacityBucket,
  QuarantineItemSummary,
  QuarantineKind,
  QuarantineStatus,
  ReviewReason,
} from "./types";

// Colour tone of a chip or a status (see components/ui.tsx).
export type Tone = "neutral" | "brand" | "ok" | "danger" | "warn";

export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

export function formatBytes(value: number | undefined): string {
  if (value === undefined) return "-";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// Relative time; future instants (expiry) read "in 3d".
export function timeAgo(iso: string): string {
  const delta = (Date.now() - new Date(iso).getTime()) / 1000;
  const seconds = Math.abs(delta);
  let amount: string;
  if (seconds < 60) amount = `${Math.floor(seconds)}s`;
  else if (seconds < 3600) amount = `${Math.floor(seconds / 60)}m`;
  else if (seconds < 86400) amount = `${Math.floor(seconds / 3600)}h`;
  else amount = `${Math.floor(seconds / 86400)}d`;
  return delta < 0 ? `in ${amount}` : `${amount} ago`;
}

// Local wall-clock time, 24-hour: "05:51".
export function clockTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
}

// Remaining time as minutes and seconds: "14:05". Never negative.
export function formatCountdown(milliseconds: number): string {
  const seconds = Math.max(0, Math.ceil(milliseconds / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

// Colour tone of each reason and status chip (see components/ui.tsx).
export const REASON_TONE: Record<ReviewReason, Tone> = {
  unknown_writer: "warn",
  suspicious_content: "danger",
  scan_incomplete: "warn",
  suspicious_query: "danger",
  recalled_suspicious_memory: "danger",
  recalled_suspicious_supplemental: "danger",
  recalled_suspicious_aggregate: "danger",
  denied_endpoint: "brand",
  auth_failed: "neutral",
  suspicious_request: "danger",
  unknown_api_writer: "warn",
  suspicious_provider_response: "danger",
  openclaw_suspicious_request: "danger",
  openclaw_unknown_writer: "warn",
  openclaw_suspicious_provider_response: "danger",
};

export const STATUS_TONE: Record<QuarantineStatus, Tone> = {
  pending: "brand",
  postponed: "neutral",
  review_side_effect_completed: "warn",
  review_side_effect_started: "warn",
  reviewed_allowed: "ok",
  reviewed_blocked: "danger",
  superseded: "neutral",
};

export const KIND_LABEL: Record<QuarantineKind, string> = {
  retain_request: "retain",
  recall_request: "recall",
  recalled_memory: "recalled memory",
  security_event: "security event",
  blocked_content: "blocked content",
};

export const REASON_LABEL: Record<ReviewReason, string> = {
  unknown_writer: "unknown writer",
  suspicious_content: "suspicious content",
  scan_incomplete: "scan incomplete",
  suspicious_query: "suspicious query",
  recalled_suspicious_memory: "suspicious recalled memory",
  recalled_suspicious_supplemental: "suspicious recall supplement",
  recalled_suspicious_aggregate: "suspicious recall result",
  denied_endpoint: "denied endpoint",
  auth_failed: "authentication failed",
  suspicious_request: "suspicious request",
  unknown_api_writer: "unknown API writer",
  suspicious_provider_response: "suspicious provider response",
  // Earlier codes have the name of their current code; only Details shows the code.
  openclaw_suspicious_request: "suspicious request",
  openclaw_unknown_writer: "unknown API writer",
  openclaw_suspicious_provider_response: "suspicious provider response",
};

export const STATUS_LABEL: Record<QuarantineStatus, string> = {
  pending: "pending",
  postponed: "postponed",
  review_side_effect_started: "needs reconcile",
  review_side_effect_completed: "needs finalize",
  reviewed_allowed: "reviewed: kept",
  reviewed_blocked: "reviewed: dropped",
  superseded: "superseded",
};

export const BUCKETS: readonly CapacityBucket[] = ["write", "read", "security"];

export const BUCKET_LABEL: Record<CapacityBucket, string> = {
  write: "Blocked writes",
  read: "Blocked reads",
  security: "Security events",
};

// Short names for the navigation.
export const BUCKET_NAV: Record<CapacityBucket, string> = {
  write: "Writes",
  read: "Reads",
  security: "Security events",
};

// Mirrors memory_router/capacity.py capacity_bucket.
const READ_REASONS: ReadonlySet<ReviewReason> = new Set<ReviewReason>([
  "suspicious_query",
  "recalled_suspicious_memory",
  "recalled_suspicious_supplemental",
  "recalled_suspicious_aggregate",
  "suspicious_provider_response",
  "openclaw_suspicious_provider_response",
]);

export function bucketOf(item: Pick<QuarantineItemSummary, "kind" | "reason">): CapacityBucket {
  if (item.kind === "retain_request") return "write";
  if (item.kind === "recall_request" || item.kind === "recalled_memory") return "read";
  return READ_REASONS.has(item.reason) ? "read" : "security";
}

// Kind prefix plus the last 8 characters: enough to tell items apart on screen.
export function shortId(id: string): string {
  const prefix = /^q_([a-z]+)/.exec(id)?.[1] ?? "q";
  return id.length <= prefix.length + 12 ? id : `${prefix}…${id.slice(-8)}`;
}

// Security events can come from callers that never authenticated; other kinds
// without a writer (recalled memory) simply have none.
export function writerLabel(item: Pick<QuarantineItemSummary, "kind" | "writer_id">): string {
  if (item.writer_id) return item.writer_id;
  return item.kind === "security_event" ? "Not signed in" : "No writer";
}

// "suspicious content" -> "Suspicious content", for chips and headings.
export function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
