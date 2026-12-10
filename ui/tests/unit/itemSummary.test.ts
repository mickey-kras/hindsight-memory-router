import { describe, expect, it } from "vitest";
import { clockTime, formatCountdown, formatTime } from "../../src/lib/format";
import { expiresInDays, itemTitle, lastSeen, metaLine, repeatText, rowText } from "../../src/lib/itemSummary";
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

describe("itemTitle", () => {
  it("names a held item from the stored record", () => {
    expect(itemTitle(record())).toBe("Held write from claude-code");
    expect(itemTitle(record({ writer_id: undefined }))).toBe("Held write");
    expect(itemTitle(record({ kind: "recall_request", writer_id: "openclaw" }))).toBe("Blocked read from openclaw");
    expect(itemTitle(record({ kind: "security_event", audit_summary: "Denied: POST /unmatched" }))).toBe("Denied: POST /unmatched");
  });

  it("adds the message count, the day and the time span of a decrypted conversation", () => {
    const day = new Date("2026-12-03T05:50:00Z").toLocaleDateString(undefined, { month: "short", day: "numeric" });
    expect(itemTitle(record(), decrypted(turns(8)))).toBe(
      `Session · 8 messages · ${day}, ${clockTime("2026-12-03T05:50:00Z")}–${clockTime("2026-12-03T05:54:00Z")}`,
    );
  });

  it("keeps the count when a conversation has no timestamps, and the record title for plain text", () => {
    expect(itemTitle(record(), decrypted(turns(1, false)))).toBe("Session · 1 message");
    expect(itemTitle(record(), decrypted("plain text"))).toBe("Held write from claude-code");
  });
});

describe("row and meta lines", () => {
  it("shows the decrypted title, else the audit summary, else the kind", () => {
    expect(rowText(record(), "Session · 2 messages")).toBe("Session · 2 messages");
    expect(rowText(record({ audit_summary: "Denied: GET /x" }), undefined)).toBe("Denied: GET /x");
    expect(rowText(record(), undefined)).toBe("Encrypted · retain");
  });

  it("joins writer, bank, held time and size", () => {
    expect(metaLine(record({ encrypted_bytes: 2048 }))).toBe(`claude-code · bank cloud · held ${formatTime("2026-12-03T05:54:20Z")} · 2.0 KiB`);
    expect(metaLine(record({ kind: "security_event", writer_id: undefined, bank_id: undefined, source_bank: "b1" }))).toBe(
      `Not signed in · source bank b1 · held ${formatTime("2026-12-03T05:54:20Z")}`,
    );
  });

  it("counts repeats as held again, or as seen for a security event", () => {
    expect(repeatText(record())).toBeNull();
    expect(repeatText(record({ requarantine_count: 2 }))).toBe("Held again ×2");
    expect(repeatText(record({ kind: "security_event", requarantine_count: 2 }))).toBe("Seen ×3");
  });

  it("gives the time of the latest repeat only when the item has one", () => {
    expect(lastSeen(record())).toBeNull();
    expect(lastSeen(record({ occurrences: ["2026-12-03T05:54:20Z"] }))).toBeNull();
    expect(lastSeen(record({ occurrences: ["2026-12-03T05:54:20Z", "2026-12-04T01:00:00Z"] }))).toBe("2026-12-04T01:00:00Z");
  });
});

describe("expiresInDays", () => {
  const now = Date.parse("2026-12-01T00:00:00Z");
  it("gives the days left inside the warning window only", () => {
    expect(expiresInDays(record(), 7, now)).toBeNull();
    expect(expiresInDays(record({ expires_at: new Date(now + 3 * DAY - 60_000).toISOString() }), 7, now)).toBe(3);
    expect(expiresInDays(record({ expires_at: new Date(now + 8 * DAY).toISOString() }), 7, now)).toBeNull();
    expect(expiresInDays(record({ expires_at: new Date(now - DAY).toISOString() }), 7, now)).toBe(0);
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
