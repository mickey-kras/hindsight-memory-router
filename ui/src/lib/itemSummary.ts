import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineKind } from "./types";
import { clockTime, formatTime, REASON_LABEL, STATUS_LABEL, timeAgo } from "./format";
import { contentCards } from "./payloadView";

// One-line descriptions of a held item. The stored record gives the list its
// line; decrypted content adds the message count and the time span in the detail.

const SUBJECT_NOUN: Record<QuarantineKind, string> = {
  retain_request: "write",
  recall_request: "read",
  recalled_memory: "recalled memory",
  blocked_content: "blocked content",
  security_event: "security event",
};

const HELD_AS: Record<QuarantineKind, string> = {
  retain_request: "Held write",
  recall_request: "Blocked read",
  recalled_memory: "Held recalled memory",
  blocked_content: "Blocked content",
  security_event: "Security event",
};

export interface ItemSummary {
  // Kind and writer: the same for every row of a list group.
  readonly subject: string;
  // What tells this item from the others of its group.
  readonly details: readonly string[];
}

interface Conversation {
  readonly messages: number;
  readonly span: string | null;
}

function conversation(decrypted: DecryptedQuarantineObject): Conversation | null {
  const lines = contentCards(decrypted.payload).flatMap((card) => card.transcript ?? []);
  if (lines.length === 0) return null;
  const times = lines.map((line) => line.timestamp).filter((time): time is string => time !== null);
  const first = times[0];
  const last = times.at(-1);
  const span = first === undefined || last === undefined ? null : `${clockTime(first)}–${clockTime(last)}`;
  return { messages: lines.length, span };
}

export function summarize(
  record: QuarantineItemSummary,
  decrypted: DecryptedQuarantineObject | null = null,
): ItemSummary {
  const chat = decrypted ? conversation(decrypted) : null;
  const noun = chat && record.kind === "retain_request" ? "session" : SUBJECT_NOUN[record.kind];
  const subject = record.writer_id ? `${record.writer_id} ${noun}` : `${noun.charAt(0).toUpperCase()}${noun.slice(1)}`;
  const details = [record.audit_summary, record.bank_id ?? record.source_bank];
  if (chat) details.push(`${chat.messages} ${chat.messages === 1 ? "message" : "messages"}`);
  details.push(chat?.span ?? `held ${formatTime(record.created_at)}`);
  return { subject, details: details.filter((part): part is string => part !== undefined && part !== "") };
}

// "claude-code session · cloud · 8 messages · 05:51–05:54"
export function summaryLine(summary: ItemSummary, withSubject = true): string {
  return (withSubject ? [summary.subject, ...summary.details] : summary.details).join(" · ");
}

export interface StatusPart {
  readonly text: string;
  // Raw value behind the text, for a tooltip.
  readonly code: string;
  readonly tone?: "reason" | "status";
}

// The one status line of the detail: "Held write · suspicious content · pending · expires in 29d".
export function statusParts(record: QuarantineItemSummary): StatusPart[] {
  const parts: StatusPart[] = [
    { text: HELD_AS[record.kind], code: record.kind },
    { text: REASON_LABEL[record.reason], code: record.reason, tone: "reason" },
    { text: STATUS_LABEL[record.status], code: record.status, tone: "status" },
  ];
  if (record.expires_at) {
    const relative = timeAgo(record.expires_at);
    parts.push({
      text: relative.startsWith("in ") ? `expires ${relative}` : `expired ${relative}`,
      code: record.expires_at,
    });
  }
  return parts;
}
