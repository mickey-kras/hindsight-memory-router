import type {
  CapacityBucket,
  QuarantineItemSummary,
  QuarantineKind,
  QuarantineStatus,
  ReviewReason,
} from "./types";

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

export const REASON_STYLE: Record<ReviewReason, string> = {
  unknown_writer: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  suspicious_content: "bg-red-500/15 text-red-300 border-red-500/30",
  scan_incomplete: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  suspicious_query: "bg-red-500/15 text-red-300 border-red-500/30",
  recalled_suspicious_memory: "bg-red-500/15 text-red-300 border-red-500/30",
  recalled_suspicious_supplemental: "bg-red-500/15 text-red-300 border-red-500/30",
  recalled_suspicious_aggregate: "bg-red-500/15 text-red-300 border-red-500/30",
  denied_endpoint: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  auth_failed: "bg-zinc-500/15 text-zinc-300 border-zinc-500/30",
  suspicious_request: "bg-red-500/15 text-red-300 border-red-500/30",
  unknown_api_writer: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  suspicious_provider_response: "bg-red-500/15 text-red-300 border-red-500/30",
  openclaw_suspicious_request: "bg-red-500/15 text-red-300 border-red-500/30",
  openclaw_unknown_writer: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  openclaw_suspicious_provider_response: "bg-red-500/15 text-red-300 border-red-500/30",
};

export const STATUS_STYLE: Record<QuarantineStatus, string> = {
  pending: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  postponed: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30",
  review_side_effect_completed: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  review_side_effect_started: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  reviewed_allowed: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  reviewed_blocked: "bg-red-500/15 text-red-300 border-red-500/30",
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
  // Each label is unique: the cleanup filter lists every reason.
  openclaw_suspicious_request: "suspicious request (earlier code)",
  openclaw_unknown_writer: "unknown API writer (earlier code)",
  openclaw_suspicious_provider_response: "suspicious provider response (earlier code)",
};

export const STATUS_LABEL: Record<QuarantineStatus, string> = {
  pending: "pending",
  postponed: "postponed",
  review_side_effect_started: "needs reconcile",
  review_side_effect_completed: "needs finalize",
  reviewed_allowed: "reviewed: kept",
  reviewed_blocked: "reviewed: dropped",
};

export const BUCKETS: readonly CapacityBucket[] = ["write", "read", "security"];

export const BUCKET_LABEL: Record<CapacityBucket, string> = {
  write: "Blocked writes",
  read: "Blocked reads",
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
  return item.kind === "security_event" ? "none (unauthenticated)" : "none";
}
