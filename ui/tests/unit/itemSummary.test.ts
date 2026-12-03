import { describe, expect, it } from "vitest";
import { clockTime, formatCountdown, formatTime } from "../../src/lib/format";
import { statusParts, summarize, summaryLine } from "../../src/lib/itemSummary";
import type { DecryptedQuarantineObject, QuarantineItemSummary } from "../../src/lib/types";

const DAY = 86_400_000;

function record(overrides: Partial<QuarantineItemSummary> = {}): QuarantineItemSummary {
  return {
    quarantine_id: "q_retain_0123456789abcdef",
    created_at: "2026-12-03T05:54:20Z",
    updated_at: "2026-12-03T05:54:20Z",
    kind: "retain_request",
    reason: "suspicious_content",
    sha256: "hash",
    status: "pending",
    postpone_count: 0,
    requarantine_count: 0,
    writer_id: "claude-code",
    bank_id: "cloud",
    ...overrides,
  };
}

function decrypted(content: string): DecryptedQuarantineObject {
  return {
    quarantine_id: "q_retain_0123456789abcdef",
    created_at: "2026-12-03T05:54:20Z",
    reason: "suspicious_content",
    payload: { action: "retain", body: { items: [{ content }] } },
  };
}

const turns = (count: number, stamped = true): string =>
  Array.from({ length: count }, (_, index) =>
    JSON.stringify({
      role: index % 2 === 0 ? "user" : "assistant",
      content: `turn ${index}`,
      ...(stamped ? { timestamp: `2026-12-03T05:5${Math.min(index, 4)}:00Z` } : {}),
    }),
  ).join("\n");

describe("summarize", () => {
  it("describes a held item from the stored record", () => {
    const summary = summarize(record());
    expect(summary.subject).toBe("claude-code write");
    expect(summary.details).toEqual(["cloud", `held ${formatTime("2026-12-03T05:54:20Z")}`]);
    expect(summaryLine(summary)).toBe(`claude-code write · cloud · held ${formatTime("2026-12-03T05:54:20Z")}`);
    // A grouped list already shows the kind and the writer in the group header.
    expect(summaryLine(summary, false)).toBe(`cloud · held ${formatTime("2026-12-03T05:54:20Z")}`);
  });

  it("adds the message count and the time span of a decrypted conversation", () => {
    const line = summaryLine(summarize(record(), decrypted(turns(8))));
    expect(line).toBe(
      `claude-code session · cloud · 8 messages · ${clockTime("2026-12-03T05:50:00Z")}–${clockTime("2026-12-03T05:54:00Z")}`,
    );
  });

  it("keeps the held time when a conversation has no timestamps or the content is plain text", () => {
    expect(summaryLine(summarize(record(), decrypted(turns(1, false))))).toBe(
      `claude-code session · cloud · 1 message · held ${formatTime("2026-12-03T05:54:20Z")}`,
    );
    expect(summaryLine(summarize(record(), decrypted("plain text")))).toBe(
      `claude-code write · cloud · held ${formatTime("2026-12-03T05:54:20Z")}`,
    );
  });

  it.each([
    ["recall_request", "openclaw", "openclaw read"],
    ["recalled_memory", undefined, "Recalled memory"],
    ["blocked_content", undefined, "Blocked content"],
    ["security_event", undefined, "Security event"],
  ] as const)("names a %s", (kind, writer_id, subject) => {
    expect(summarize(record({ kind, writer_id })).subject).toBe(subject);
  });

  it("uses the audit summary and the source bank when present", () => {
    const summary = summarize(
      record({ kind: "security_event", writer_id: undefined, bank_id: undefined, source_bank: "b1", audit_summary: "Denied: POST /unmatched" }),
    );
    expect(summary.details.slice(0, 2)).toEqual(["Denied: POST /unmatched", "b1"]);
    expect(summarize(record({ bank_id: undefined })).details).toHaveLength(1);
  });
});

describe("statusParts", () => {
  it("joins kind, reason, status, and expiry into one line", () => {
    const parts = statusParts(record({ expires_at: new Date(Date.now() + 29 * DAY + 60_000).toISOString() }));
    expect(parts.map((part) => part.text).join(" · ")).toBe("Held write · suspicious content · pending · expires in 29d");
    expect(parts.map((part) => part.code).slice(0, 3)).toEqual(["retain_request", "suspicious_content", "pending"]);
    expect(parts.map((part) => part.tone)).toEqual([undefined, "reason", "status", undefined]);
  });

  it("states a passed expiry and leaves out a missing one", () => {
    const past = statusParts(record({ kind: "recalled_memory", status: "postponed", expires_at: new Date(Date.now() - 2 * DAY - 60_000).toISOString() }));
    expect(past.map((part) => part.text)).toEqual(["Held recalled memory", "suspicious content", "postponed", "expired 2d ago"]);
    expect(statusParts(record({ kind: "security_event", reason: "auth_failed" })).map((part) => part.text)).toEqual([
      "Security event",
      "authentication failed",
      "pending",
    ]);
  });
});

describe("time helpers", () => {
  it("formats a countdown as minutes and seconds", () => {
    expect(formatCountdown(14 * 60_000 + 5_000)).toBe("14:05");
    expect(formatCountdown(900)).toBe("0:01");
    expect(formatCountdown(-5)).toBe("0:00");
  });

  it("shows a 24-hour clock time and passes an invalid value through", () => {
    expect(clockTime("2026-12-03T05:51:00Z")).toMatch(/^\d{2}:\d{2}$/);
    expect(clockTime("not a time")).toBe("not a time");
  });
});
