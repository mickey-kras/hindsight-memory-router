import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineKind } from "./types";
import { clockTime, formatBytes, formatTime, KIND_LABEL, plural, writerLabel } from "./format";
import { contentCards } from "./payloadView";

// Titles and short lines of a held item. The stored record gives the list its
// text; decrypted content adds the message count and the time span.

const HELD_AS: Record<QuarantineKind, string> = {
  retain_request: "Held write",
  recall_request: "Blocked read",
  recalled_memory: "Held recalled memory",
  blocked_content: "Blocked content",
  security_event: "Security event",
};

interface Conversation {
  readonly messages: number;
  readonly span: string | null;
  // "Dec 2" of the first message, when it has a time.
  readonly day: string | null;
}

function conversation(decrypted: DecryptedQuarantineObject): Conversation | null {
  const lines = contentCards(decrypted.payload).flatMap((card) => card.transcript ?? []);
  if (lines.length === 0) return null;
  const times = lines.map((line) => line.timestamp).filter((time): time is string => time !== null);
  const first = times[0];
  const last = times.at(-1);
  const span = first === undefined || last === undefined ? null : `${clockTime(first)}–${clockTime(last)}`;
  return { messages: lines.length, span, day: first === undefined ? null : shortDay(first) };
}

function shortDay(iso: string): string | null {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

// The title of an item: "Session · 10 messages · Dec 2, 21:51–21:54" for a
// decrypted conversation, else the audit summary, else "Held write from main".
export function itemTitle(record: QuarantineItemSummary, decrypted: DecryptedQuarantineObject | null = null): string {
  const chat = decrypted ? conversation(decrypted) : null;
  if (chat) {
    const when = [chat.day, chat.span].filter((part): part is string => part !== null).join(", ");
    return ["Session", plural(chat.messages, "message"), when].filter((part) => part !== "").join(" · ");
  }
  if (record.audit_summary) return record.audit_summary;
  return record.writer_id ? `${HELD_AS[record.kind]} from ${record.writer_id}` : HELD_AS[record.kind];
}

// The text of a list row. The group header already names the writer and the bank.
export function rowText(record: QuarantineItemSummary, decryptedTitle: string | undefined): string {
  return decryptedTitle ?? record.audit_summary ?? `Encrypted · ${KIND_LABEL[record.kind]}`;
}

// The line under the detail title: writer, bank, held time and size.
function bankText(record: QuarantineItemSummary): string | null {
  if (record.bank_id) return `bank ${record.bank_id}`;
  return record.source_bank ? `source bank ${record.source_bank}` : null;
}

export function metaLine(record: QuarantineItemSummary): string {
  return [
    writerLabel(record),
    bankText(record),
    `held ${formatTime(record.created_at)}`,
    record.encrypted_bytes === undefined ? null : formatBytes(record.encrypted_bytes),
  ]
    .filter((part): part is string => part !== null)
    .join(" · ");
}

// Days until expiry, when the item expires inside the warning window; otherwise null.
export function expiresInDays(record: QuarantineItemSummary, windowDays: number, now = Date.now()): number | null {
  if (!record.expires_at) return null;
  const left = Date.parse(record.expires_at) - now;
  if (Number.isNaN(left) || left > windowDays * 86_400_000) return null;
  return Math.max(0, Math.ceil(left / 86_400_000));
}

// How often an item came back: "Held again ×2", or "Seen ×3" for a security event.
export function repeatText(record: QuarantineItemSummary): string | null {
  if (record.requarantine_count <= 0) return null;
  return record.kind === "security_event" ? `Seen ×${record.requarantine_count + 1}` : `Held again ×${record.requarantine_count}`;
}

// The time of the latest repeat. null for an item without a repeat, and for one stored before the router kept the times.
export function lastSeen(record: QuarantineItemSummary): string | null {
  const times = record.occurrences ?? [];
  const last = times.at(-1);
  return times.length > 1 && last !== undefined ? last : null;
}
