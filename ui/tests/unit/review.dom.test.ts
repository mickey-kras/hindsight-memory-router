// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { QuarantineItemSummary, QuarantineStats } from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  rejectItem: vi.fn(),
  postponeItem: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { BulkBar } = await import("../../src/components/BulkBar");
const { QueueView } = await import("../../src/components/QueueView");
const { StatsBar } = await import("../../src/components/StatsBar");
const { TokenPrompt } = await import("../../src/components/TokenPrompt");
const { bucketOf, shortId, timeAgo, writerLabel } = await import("../../src/lib/format");

const TOKENS = { read: "r", review: "rv", cleanup: "" };

function item(id: string, overrides: Partial<QuarantineItemSummary> = {}): QuarantineItemSummary {
  return {
    quarantine_id: id,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind: "retain_request",
    reason: "suspicious_content",
    sha256: `sha-${id}`,
    status: "pending",
    postpone_count: 0,
    requarantine_count: 0,
    writer_id: "alice",
    ...overrides,
  };
}

const STATS: QuarantineStats = {
  total_items: 5,
  pending_items: 5,
  postponed_items: 0,
  review_side_effect_started_items: 0,
  review_side_effect_completed_items: 0,
  reviewed_allowed_items: 0,
  reviewed_blocked_items: 0,
  encrypted_bytes: 0,
  event_count: 0,
  banks: [],
  capacity: {
    buckets: [
      { bucket: "write", pending_items: 3, max_pending_items: 100 },
      { bucket: "read", pending_items: 1, max_pending_items: 100 },
      { bucket: "security", pending_items: 1, max_pending_items: 100 },
    ],
    max_pending_items_per_writer: 45,
    max_pending_reads_per_principal: 50,
    unknown_writer_reserve: 10,
    security_event_identities: 60,
    security_event_identity_limit: 64,
    principals: [
      { bucket: "write", principal_id: "alice", pending_items: 45, limit: 45 },
      { bucket: "write", unknown_writer: true, pending_items: 8, limit: 10 },
      { bucket: "write", principal_id: "bob", pending_items: 1, limit: 45 },
      { bucket: "read", principal_id: "carol", pending_items: 1, limit: 50 },
    ],
  },
};

beforeEach(() => {
  vi.resetAllMocks();
});

afterEach(cleanup);

describe("format helpers", () => {
  it("shortens long IDs and names missing writers", () => {
    expect(shortId("q_security_0123456789abcdef0123456789")).toBe("security…23456789");
    expect(shortId("q_x_1")).toBe("q_x_1");
    expect(writerLabel({ kind: "security_event" })).toBe("none (unauthenticated)");
    expect(writerLabel({ kind: "recalled_memory" })).toBe("none");
    expect(writerLabel({ kind: "retain_request", writer_id: "w" })).toBe("w");
  });

  it("renders past and future relative times", () => {
    const hour = 3_600_000;
    expect(timeAgo(new Date(Date.now() - 2 * hour).toISOString())).toBe("2h ago");
    expect(timeAgo(new Date(Date.now() + 3 * 24 * hour + 1000).toISOString())).toBe("in 3d");
    expect(timeAgo(new Date(Date.now() - 5 * 60_000).toISOString())).toBe("5m ago");
  });

  it.each([
    ["retain_request", "suspicious_content", "write"],
    ["recall_request", "suspicious_query", "read"],
    ["security_event", "recalled_suspicious_aggregate", "read"],
    ["security_event", "auth_failed", "security"],
  ] as const)("classifies %s/%s as %s", (kind, reason, bucket) => {
    expect(bucketOf({ kind, reason })).toBe(bucket);
  });
});

describe("StatsBar", () => {
  it("switches lists and shows per-principal usage against caps", () => {
    const onSelectBucket = vi.fn();
    render(createElement(StatsBar, { stats: STATS, counts: { write: 3 }, active: "write", onSelectBucket }));
    expect(screen.getByTestId("pending").textContent).toBe("5");
    expect(screen.getByTestId("tab-write").textContent).toContain("3");
    expect(screen.getByTestId("tab-read").textContent).toContain("…");
    const usage = screen.getByTestId("usage");
    expect(usage.textContent).toContain("alice 45/45");
    expect(usage.textContent).toContain("unknown writers 8/10");
    expect(usage.textContent).not.toContain("carol");
    expect(screen.getByText("alice 45/45").className).toContain("red");
    expect(screen.getByText("unknown writers 8/10").className).toContain("amber");
    fireEvent.click(screen.getByTestId("tab-security"));
    expect(onSelectBucket).toHaveBeenCalledWith("security");
  });

  it("shows identity usage for security events and nothing without capacity", () => {
    render(createElement(StatsBar, { stats: STATS, active: "security", onSelectBucket: vi.fn() }));
    expect(screen.getByTestId("usage").textContent).toBe("identities 60/64");
    cleanup();
    render(createElement(StatsBar, { stats: { ...STATS, capacity: undefined }, active: "write" }));
    expect(screen.queryByTestId("usage")).toBeNull();
    expect(screen.queryByRole("tablist")).toBeNull();
  });
});

describe("QueueView", () => {
  const base = { total: 3, selectedId: null, loadingMore: false, onSelect: vi.fn(), onLoadMore: vi.fn() };
  const items = [
    item("q_a", { created_at: "2026-01-03T00:00:00Z" }),
    item("q_b", { writer_id: "bob", created_at: "2026-01-01T00:00:00Z" }),
    item("q_c", { created_at: "2026-01-02T00:00:00Z", reason: "unknown_writer" }),
  ];
  const rows = () => screen.getAllByTestId(/^row-/).map((row) => row.dataset["testid"]);

  it("groups, filters, and sorts by age", () => {
    render(createElement(QueueView, { ...base, items }));
    expect(screen.getAllByTestId("queue-group")).toHaveLength(3);
    fireEvent.click(screen.getByLabelText(/Group by/));
    expect(screen.queryAllByTestId("queue-group")).toHaveLength(0);
    expect(rows()).toEqual(["row-q_b", "row-q_c", "row-q_a"]);
    fireEvent.change(screen.getByLabelText("sort by age"), { target: { value: "newest" } });
    expect(rows()).toEqual(["row-q_a", "row-q_c", "row-q_b"]);
    fireEvent.change(screen.getByLabelText("filter by writer"), { target: { value: "alice" } });
    expect(rows()).toEqual(["row-q_a", "row-q_c"]);
    expect(screen.getByText(/2 of 3 shown/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("filter by reason"), { target: { value: "unknown_writer" } });
    expect(rows()).toEqual(["row-q_c"]);
    fireEvent.change(screen.getByLabelText("filter by kind"), { target: { value: "retain_request" } });
    expect(rows()).toEqual(["row-q_c"]);
  });

  it("moves the selection with the keyboard", () => {
    const onNavigate = vi.fn();
    Element.prototype.scrollIntoView = vi.fn();
    const { rerender } = render(createElement(QueueView, { ...base, items, onNavigate }));
    fireEvent.keyDown(window, { key: "j" });
    // Groups keep the age order of their first item: q_b, q_c, q_a.
    expect(onNavigate).toHaveBeenLastCalledWith(expect.objectContaining({ quarantine_id: "q_b" }));
    rerender(createElement(QueueView, { ...base, items, onNavigate, selectedId: "q_b" }));
    fireEvent.keyDown(window, { key: "ArrowDown" });
    expect(onNavigate).toHaveBeenLastCalledWith(expect.objectContaining({ quarantine_id: "q_c" }));
    fireEvent.keyDown(window, { key: "k" });
    expect(onNavigate).toHaveBeenLastCalledWith(expect.objectContaining({ quarantine_id: "q_b" }));
    fireEvent.keyDown(window, { key: "x" });
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    expect(onNavigate).toHaveBeenCalledTimes(3);
  });

  it("limits bulk selection to one group", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      createElement(QueueView, { ...base, items, bulk: { selected: new Set<string>(), onChange } }),
    );
    fireEvent.click(screen.getAllByText("select group")[0] as HTMLElement);
    expect([...(onChange.mock.lastCall?.[0] as Set<string>)]).toEqual(["q_b"]);
    rerender(createElement(QueueView, { ...base, items, bulk: { selected: new Set(["q_b"]), onChange } }));
    expect(screen.getByLabelText<HTMLInputElement>("select q_a for bulk review").disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("select q_b for bulk review"));
    expect([...(onChange.mock.lastCall?.[0] as Set<string>)]).toEqual([]);
  });

  it("uses the list-specific empty text", () => {
    render(createElement(QueueView, { ...base, items: [], total: 0, emptyText: "No security events to review." }));
    expect(screen.getByTestId("queue-empty").textContent).toBe("No security events to review.");
  });
});

describe("TokenPrompt", () => {
  it("submits a trimmed token only when present", () => {
    const onSubmit = vi.fn();
    render(createElement(TokenPrompt, { scope: "review", onSubmit }));
    const form = screen.getByTestId("token-prompt-review");
    fireEvent.submit(form);
    expect(onSubmit).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("review token"), { target: { value: "  secret  " } });
    fireEvent.submit(form);
    expect(onSubmit).toHaveBeenCalledWith("secret");
  });
});

describe("BulkBar", () => {
  const events = [
    item("q_e1", { kind: "security_event", reason: "auth_failed" }),
    item("q_e2", { kind: "security_event", reason: "auth_failed" }),
  ];

  it("dismisses each selected item after one confirmation and reports failures", async () => {
    vi.mocked(api.rejectItem)
      .mockResolvedValueOnce({ rejected: true })
      .mockRejectedValueOnce(new api.ApiError(409, "quarantine_review_changed", "changed"));
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: TOKENS, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId("bulk-reject").textContent).toBe("Dismiss");
    fireEvent.click(screen.getByTestId("bulk-reject"));
    expect(screen.getByText("Dismiss 2 items?")).toBeTruthy();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(vi.mocked(api.rejectItem).mock.calls.map((call) => [call[1], call[2]])).toEqual([
      ["q_e1", "sha-q_e1"],
      ["q_e2", "sha-q_e2"],
    ]);
    expect(onDone).toHaveBeenCalledWith("dismiss: 1 of 2 items", ["q_e2: quarantine_review_changed"]);
  });

  it("postpones, cancels, and clears", async () => {
    vi.mocked(api.postponeItem).mockRejectedValueOnce(new Error("network")).mockResolvedValueOnce({});
    const onDone = vi.fn();
    const onClear = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: TOKENS, onDone, onClear, onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-postpone"));
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("bulk-confirm")).toBeNull();
    fireEvent.click(screen.getByTestId("bulk-postpone"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("postpone: 1 of 2 items", ["q_e1"]));
    fireEvent.click(screen.getByText("Clear selection"));
    expect(onClear).toHaveBeenCalled();
  });

  it("stops and expires a host session on 401", async () => {
    vi.mocked(api.rejectItem).mockRejectedValue(new api.ApiError(401, "unauthorized", "expired"));
    const onDone = vi.fn();
    const onUnauthorized = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: "host", onDone, onClear: vi.fn(), onUnauthorized }));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
    expect(api.rejectItem).toHaveBeenCalledOnce();
    expect(onDone).not.toHaveBeenCalled();
  });

  it("renders nothing without items", () => {
    const { container } = render(
      createElement(BulkBar, { items: [], tokens: TOKENS, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }),
    );
    expect(container.innerHTML).toBe("");
  });
});
