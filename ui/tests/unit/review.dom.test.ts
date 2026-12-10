// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  BulkReviewResponse,
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineStats,
} from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  bulkReview: vi.fn(),
  fetchItem: vi.fn(),
  reevaluateItem: vi.fn(),
}));
vi.mock("../../src/lib/quarantineCrypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/quarantineCrypto")>()),
  decryptEnvelope: vi.fn(),
}));
vi.mock("../../src/lib/reviewAgent", () => ({ decryptWithReviewAgentKeyId: vi.fn() }));

const api = await import("../../src/lib/api");
const crypto = await import("../../src/lib/quarantineCrypto");
const agent = await import("../../src/lib/reviewAgent");
const { HardwareKeyError } = await import("../../src/lib/hardwareKey");
const { BulkBar } = await import("../../src/components/BulkBar");
const { QueueView } = await import("../../src/components/QueueView");
const { Sidebar, WarningStrip } = await import("../../src/components/Shell");
const { CleanupPanel } = await import("../../src/components/CleanupPanel");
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
  superseded_items: 0,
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
    expect(writerLabel({ kind: "security_event" })).toBe("Not signed in");
    expect(writerLabel({ kind: "recalled_memory" })).toBe("No writer");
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

describe("Sidebar", () => {
  const nav = { view: "write" as const, counts: { write: 3 }, warned: new Set<"write" | "read" | "security">(["write"]), showKeys: false };
  const shell = { productName: "Memory Router", theme: "dark" as const, onTheme: vi.fn(), session: null };

  it("switches lists and shows the open count and a warning dot", () => {
    const onView = vi.fn();
    render(createElement(Sidebar, { ...nav, ...shell, onView }));
    expect(screen.getByRole("heading", { name: "Memory Router" })).toBeTruthy();
    expect(screen.getByTestId("tab-write").getAttribute("aria-selected")).toBe("true");
    expect(screen.getByTestId("tab-write").textContent).toBe("Writes3");
    expect(screen.getByTestId("tab-read").textContent).toBe("Reads…");
    expect(screen.getByTestId("tab-write").querySelector('[data-testid="warn-dot"]')).toBeTruthy();
    expect(screen.getByTestId("tab-read").querySelector('[data-testid="warn-dot"]')).toBeNull();
    expect(screen.queryByTestId("security-keys-toggle")).toBeNull();
    fireEvent.click(screen.getByTestId("tab-security"));
    expect(onView).toHaveBeenCalledWith("security");
    fireEvent.click(screen.getByTestId("nav-cleanup"));
    expect(onView).toHaveBeenCalledWith("cleanup");
  });

  it("leaves the brand out when the host hides it, and offers the keys page", () => {
    render(createElement(Sidebar, { ...nav, ...shell, productName: null, showKeys: true, onView: vi.fn() }));
    expect(screen.queryByRole("heading")).toBeNull();
    expect(screen.getByTestId("security-keys-toggle")).toBeTruthy();
  });
});

describe("WarningStrip", () => {
  it("shows each line in one strip, and nothing without a line", () => {
    const { rerender } = render(createElement(WarningStrip, {
      lines: [
        { kind: "limit", lead: "alice is near the limit: 45 of 50 pending.", text: "At 50, the router rejects new writes that need a review." },
        { kind: "expiry", lead: "2 items expire within 7 days.", text: "The router deletes an expired item without a review." },
      ],
    }));
    expect(screen.getByTestId("queue-warnings").textContent).toBe(
      "alice is near the limit: 45 of 50 pending. At 50, the router rejects new writes that need a review." +
        "2 items expire within 7 days. The router deletes an expired item without a review.",
    );
    rerender(createElement(WarningStrip, { lines: [] }));
    expect(screen.queryByTestId("queue-warnings")).toBeNull();
  });
});

describe("Cleanup statistics", () => {
  it("names review outcomes differently from the blocked lists", () => {
    render(createElement(CleanupPanel, {
      tokens: "host", stats: { ...STATS, postponed_items: 2, superseded_items: 3, reviewed_allowed_items: 4, reviewed_blocked_items: 7, encrypted_bytes: 4096, event_count: 9 },
      onUnauthorized: vi.fn(), onDone: vi.fn(),
    }));
    const stats = screen.getByTestId("cleanup-stats");
    expect([...stats.querySelectorAll("dt")].map((label) => label.textContent)).toEqual([
      "Held", "Encrypted size", "Need reconcile", "Reviewed", "Audit events",
    ]);
    expect(screen.getByTestId("reviewed").textContent).toBe("kept 4 / dropped 7");
    expect(stats.firstElementChild?.textContent).toBe("Held72 postponed, 3 superseded");
    expect(stats.textContent).toContain("4.0 KiB");
  });
});

describe("QueueView", () => {
  const base = {
    total: 3, selectedId: null, loadingMore: false, onSelect: vi.fn(), onLoadMore: vi.fn(),
    status: "pending" as const, statusCounts: { pending: 3, postponed: 0 }, onStatus: vi.fn(),
    wouldPass: false, onWouldPass: vi.fn(), compact: false, decryptedTitles: new Map<string, string>(), expiryWindowDays: 7,
  };
  const items = [
    item("q_a", { created_at: "2026-01-03T00:00:00Z" }),
    item("q_b", { writer_id: "bob", created_at: "2026-01-01T00:00:00Z" }),
    item("q_c", { created_at: "2026-01-02T00:00:00Z", reason: "unknown_writer" }),
  ];
  const rows = () => screen.getAllByTestId(/^row-/).map((row) => row.dataset["testid"]);
  const summaries = () => screen.getAllByTestId("queue-summary").map((summary) => summary.textContent);

  it("puts reason, writer, bank and count in the group header, and what differs in the row", () => {
    const listed = [
      item("q_retain_0123456789abcdef", { bank_id: "cloud", requarantine_count: 2 }),
      item("q_security_0123456789abcdef", {
        kind: "security_event", reason: "denied_endpoint", writer_id: undefined, audit_summary: "Denied: POST /unmatched",
      }),
    ];
    const decryptedTitles = new Map([["q_retain_0123456789abcdef", "Session · 4 messages"]]);
    render(createElement(QueueView, { ...base, items: listed, decryptedTitles }));
    const headers = screen.getAllByTestId("queue-group").map((header) => header.textContent);
    expect(headers[0]).toBe("Suspicious contentalicecloud1 item");
    expect(headers[1]).toBe("Denied endpointNot signed in1 itemsecurity event");
    expect(summaries()).toEqual(["Session · 4 messages", "Denied: POST /unmatched"]);
    expect(screen.getByTestId("row-q_retain_0123456789abcdef").textContent).toContain("Held again ×2");
    expect(screen.getByTestId("row-q_retain_0123456789abcdef").querySelector("button[title]")?.getAttribute("title")).toBe(
      "q_retain_0123456789abcdef",
    );
    // Without groups, each row names its reason and its writer.
    fireEvent.change(screen.getByLabelText("group by"), { target: { value: "none" } });
    expect(screen.queryAllByTestId("queue-group")).toHaveLength(0);
    expect(screen.getByTestId("row-q_retain_0123456789abcdef").textContent).toContain("Suspicious content");
    expect(screen.getByTestId("row-q_security_0123456789abcdef").textContent).toContain("Not signed in");
  });

  it("folds the reason record of an older blocked read under its blocked content", () => {
    const read = { reason: "suspicious_provider_response" as const, bank_id: "cloud" };
    const listed = [
      item("q_event", { ...read, kind: "security_event", created_at: "2026-01-01T00:00:00.000Z" }),
      item("q_content", { ...read, kind: "blocked_content", created_at: "2026-01-01T00:00:00.016Z" }),
      item("q_alone", { ...read, kind: "security_event", created_at: "2026-01-02T00:00:00.000Z" }),
    ];
    render(createElement(QueueView, { ...base, items: listed }));
    expect(rows()).toEqual(["row-q_content", "row-q_alone"]);
    expect(screen.getByTestId("paired-events").textContent).toContain("1 reason records of older blocked reads are folded");
    fireEvent.click(screen.getByRole("button", { name: "Show them" }));
    expect(rows()).toEqual(["row-q_event", "row-q_alone", "row-q_content"]);
    fireEvent.click(screen.getByRole("button", { name: "Fold them" }));
    expect(rows()).toEqual(["row-q_content", "row-q_alone"]);
  });

  it("shows the time of the latest repeat on the row", () => {
    const seen = new Date(Date.now() - 2 * 3_600_000).toISOString();
    render(createElement(QueueView, {
      ...base,
      items: [item("q_a", { requarantine_count: 1, occurrences: ["2026-01-01T00:00:00Z", seen] })],
    }));
    expect(screen.getByTestId("row-q_a").textContent).toContain("Held again ×1 · last 2h ago");
  });

  it("shows an encrypted row by its kind until the item is decrypted", () => {
    render(createElement(QueueView, { ...base, items: [item("q_a")] }));
    expect(summaries()).toEqual(["Encrypted · retain"]);
  });

  it("groups, filters as chips, and sorts by age", () => {
    render(createElement(QueueView, { ...base, items }));
    expect(screen.getAllByTestId("queue-group")).toHaveLength(3);
    fireEvent.change(screen.getByLabelText("group by"), { target: { value: "none" } });
    expect(rows()).toEqual(["row-q_b", "row-q_c", "row-q_a"]);
    fireEvent.change(screen.getByLabelText("sort by"), { target: { value: "newest" } });
    expect(rows()).toEqual(["row-q_a", "row-q_c", "row-q_b"]);
    fireEvent.click(screen.getByTestId("filter-open"));
    fireEvent.change(screen.getByLabelText("filter by writer"), { target: { value: "alice" } });
    expect(rows()).toEqual(["row-q_a", "row-q_c"]);
    expect(screen.getByText(/2 of 3 shown/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("filter by reason"), { target: { value: "unknown writer" } });
    expect(rows()).toEqual(["row-q_c"]);
    fireEvent.change(screen.getByLabelText("filter by kind"), { target: { value: "retain_request" } });
    expect(rows()).toEqual(["row-q_c"]);
    expect(screen.getByTestId("filter-open").textContent).toBe("Filter3");
    fireEvent.click(screen.getByLabelText("remove filter Reason: unknown writer"));
    expect(rows()).toEqual(["row-q_a", "row-q_c"]);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("filter-menu")).toBeNull();
  });

  it("asks the console for the items that pass the current rules", () => {
    const onWouldPass = vi.fn();
    const view = render(createElement(QueueView, { ...base, items, onWouldPass }));
    fireEvent.click(screen.getByTestId("filter-open"));
    fireEvent.click(screen.getByTestId("clean-only"));
    expect(onWouldPass).toHaveBeenCalledWith(true);
    view.rerender(createElement(QueueView, { ...base, items, onWouldPass, wouldPass: true }));
    fireEvent.click(screen.getByLabelText("remove filter Passes current rules"));
    expect(onWouldPass).toHaveBeenLastCalledWith(false);
  });

  it("switches status, and shows Needs action only when items need it", () => {
    const onStatus = vi.fn();
    const view = render(createElement(QueueView, { ...base, items, onStatus }));
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Pending3", "Postponed0"]);
    fireEvent.click(screen.getByTestId("status-postponed"));
    expect(onStatus).toHaveBeenCalledWith("postponed");
    view.rerender(createElement(QueueView, { ...base, items, onStatus, statusCounts: { pending: 3, postponed: 0, action: 2 } }));
    expect(screen.getByTestId("status-action").textContent).toBe("Needs action2");
  });

  it("collapses a group and shows long groups ten rows at a time", () => {
    const many = Array.from({ length: 12 }, (_unused, index) => item(`q_m${String(index).padStart(2, "0")}`));
    render(createElement(QueueView, { ...base, items: many, total: 12 }));
    expect(rows()).toHaveLength(10);
    fireEvent.click(screen.getByText(/Show 2 more/));
    expect(rows()).toHaveLength(12);
    fireEvent.click(screen.getByLabelText("collapse group"));
    expect(screen.queryAllByTestId(/^row-/)).toHaveLength(0);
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
    // A key does not act on the list behind a dialog.
    const dialog = document.body.appendChild(Object.assign(document.createElement("div"), { role: "dialog" }));
    dialog.setAttribute("aria-modal", "true");
    fireEvent.keyDown(window, { key: "j" });
    expect(onNavigate).toHaveBeenCalledTimes(3);
    dialog.remove();
  });

  it("limits bulk selection to one group and says why on the page", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      createElement(QueueView, { ...base, items, bulk: { selected: new Set<string>(), onChange } }),
    );
    expect(screen.queryByTestId("bulk-scope-note")).toBeNull();
    fireEvent.click(screen.getAllByTestId("select-group")[0] as HTMLElement);
    expect([...(onChange.mock.lastCall?.[0] as Set<string>)]).toEqual(["q_b"]);
    rerender(createElement(QueueView, { ...base, items, bulk: { selected: new Set(["q_b"]), onChange } }));
    expect(screen.getByLabelText<HTMLInputElement>("select q_a for bulk review").disabled).toBe(true);
    expect(screen.getAllByTestId<HTMLInputElement>("select-group")[1]?.disabled).toBe(true);
    expect(screen.getByTestId("bulk-scope-note").textContent).toContain("one kind, reason, and writer");
    fireEvent.click(screen.getByLabelText("select q_b for bulk review"));
    expect([...(onChange.mock.lastCall?.[0] as Set<string>)]).toEqual([]);
  });

  it("selects the 50 oldest items of a larger group", () => {
    const onChange = vi.fn();
    const many = Array.from({ length: 66 }, (_unused, index) =>
      item(`q_m${String(index).padStart(2, "0")}`, { created_at: new Date(Date.UTC(2026, 0, 1, 0, index)).toISOString() }),
    );
    render(createElement(QueueView, { ...base, items: [...many].reverse(), total: 66, bulk: { selected: new Set<string>(), onChange } }));
    fireEvent.click(screen.getByTestId("select-group"));
    const selected = [...(onChange.mock.lastCall?.[0] as Set<string>)];
    expect(selected).toHaveLength(50);
    expect(selected).toEqual(many.slice(0, 50).map((entry) => entry.quarantine_id));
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
  const writes = [item("q_w1"), item("q_w2", { reevaluation: { would_pass: true, evaluated_at: "2026-01-02T00:00:00Z", sha256: "sha-q_w2", scanner_policy: "p", findings: [] } })];
  const snapshots = (items: QuarantineItemSummary[]) =>
    items.map((entry) => ({ quarantine_id: entry.quarantine_id, expected_sha256: entry.sha256, expected_updated_at: entry.updated_at }));
  const response = (action: BulkReviewResponse["action"], results: BulkReviewResponse["results"]): BulkReviewResponse => {
    const succeeded = results.filter((result) => result.ok).length;
    return { bulk: true, action, total: results.length, succeeded, failed: results.length - succeeded, results };
  };
  const ok = (id: string) => ({ quarantine_id: id, ok: true as const, result: {} });
  const plaintext = (id: string) => ({ quarantine_id: id, payload: { text: id } }) as DecryptedQuarantineObject;
  const KEY = { key: {} as CryptoKey, keyId: "a".repeat(64) };
  const SESSION = { kind: "hardware", token: "t", expiresAt: "2099-01-01T00:00:00Z", credential: "c", postponeStepUp: false } as const;

  beforeEach(() => {
    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) => {
      const record = writes.find((entry) => entry.quarantine_id === id);
      return Promise.resolve({ record: { ...record, sha256: `fresh-${id}` }, encrypted: { version: 2, id, encryption: {} } } as unknown as QuarantineItemResponse);
    });
    vi.mocked(crypto.decryptEnvelope).mockImplementation((envelope) =>
      Promise.resolve(plaintext((envelope as unknown as { id: string }).id)),
    );
  });

  it("dismisses the selection with one request and reports failures", async () => {
    vi.mocked(api.bulkReview).mockResolvedValue(
      response("reject", [
        ok("q_e1"),
        { quarantine_id: "q_e2", ok: false, status: 409, error: "quarantine_review_changed", message: "changed" },
      ]),
    );
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: TOKENS, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId("bulk-reject").textContent).toBe("Dismiss");
    expect(screen.queryByTestId("bulk-approve")).toBeNull();
    fireEvent.click(screen.getByTestId("bulk-reject"));
    expect(screen.getByText("Dismiss 2 items?")).toBeTruthy();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.bulkReview).toHaveBeenCalledOnce();
    expect(api.bulkReview).toHaveBeenCalledWith(TOKENS, "reject", snapshots(events));
    expect(onDone).toHaveBeenCalledWith("dismiss: 1 of 2 items", [
      { id: "q_e2", reason: "This item changed since you opened it (it was blocked again). Refresh and retry." },
    ]);
  });

  it("reports every item when the router refuses the set or the touch is cancelled", async () => {
    vi.mocked(api.bulkReview).mockRejectedValue(new HardwareKeyError("hardware_key_cancelled", "cancelled"));
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: SESSION, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    const reason = "The security key prompt was cancelled or timed out.";
    await waitFor(() =>
      expect(onDone).toHaveBeenCalledWith("dismiss: 0 of 2 items", [{ id: "q_e1", reason }, { id: "q_e2", reason }]),
    );
  });

  it("leaves an item in a reconcile state out of the request", async () => {
    vi.mocked(api.bulkReview).mockResolvedValue(response("reject", [ok("q_w1")]));
    const onDone = vi.fn();
    const stuck = item("q_w3", { status: "review_side_effect_started" });
    render(createElement(BulkBar, { items: [writes[0]!, stuck], tokens: TOKENS, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    expect(screen.getByText("Reject 1 item?")).toBeTruthy();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.bulkReview).toHaveBeenCalledWith(TOKENS, "reject", snapshots([writes[0]!]));
    expect(onDone).toHaveBeenCalledWith("reject: 1 of 2 items", [
      { id: "q_w3", reason: "This item waits for a reconcile or a finalize step. Open the item." },
    ]);
  });

  it("shows no scan result that the fetched record does not have", async () => {
    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) => {
      const current = { ...writes.find((entry) => entry.quarantine_id === id) };
      delete current.reevaluation;
      return Promise.resolve({ record: current, encrypted: { version: 2, id, encryption: {} } } as unknown as QuarantineItemResponse);
    });
    render(createElement(BulkBar, { items: writes, tokens: SESSION, localKey: KEY, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-approve"));
    const rows = (await screen.findByTestId("bulk-approve-list")).querySelectorAll("li");
    expect(rows[1]?.textContent).toContain("not scanned again");
    expect(rows[1]?.textContent).not.toContain("passes the current rules");
  });

  it("decrypts each item, shows the list, and approves the set with one request", async () => {
    vi.mocked(api.bulkReview).mockResolvedValue(response("approve", [ok("q_w1"), ok("q_w2")]));
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: writes, tokens: SESSION, localKey: KEY, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId("bulk-hint").textContent).toContain("One security key touch confirms the full set.");
    fireEvent.click(screen.getByTestId("bulk-approve"));
    const rows = (await screen.findByTestId("bulk-approve-list")).querySelectorAll("li");
    expect(api.bulkReview).not.toHaveBeenCalled();
    expect(rows).toHaveLength(2);
    expect(rows[0]?.textContent).toContain("Held write from alice");
    expect(rows[0]?.textContent).toContain("not scanned again");
    expect(rows[1]?.textContent).toContain("passes the current rules");
    expect(screen.getByText("Approve into memory 2 items?")).toBeTruthy();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("approve into memory: 2 of 2 items", []));
    expect(vi.mocked(crypto.decryptEnvelope).mock.calls.map((call) => [call[1], call[2]])).toEqual([
      [KEY.key, KEY.keyId],
      [KEY.key, KEY.keyId],
    ]);
    // The entries name the version that the browser decrypted.
    expect(api.bulkReview).toHaveBeenCalledWith(
      SESSION,
      "approve",
      ["q_w1", "q_w2"].map((id) => ({
        quarantine_id: id,
        expected_sha256: `fresh-${id}`,
        expected_updated_at: "2026-01-01T00:00:00Z",
        decrypted: plaintext(id),
        key_id: KEY.keyId,
      })),
    );
  });

  it("approves only the items that decrypt and reports the others", async () => {
    vi.mocked(crypto.decryptEnvelope).mockRejectedValueOnce(new crypto.DecryptError("wrong decryption key for this quarantine envelope"));
    vi.mocked(api.bulkReview).mockResolvedValue(response("approve", [ok("q_w2")]));
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: writes, tokens: TOKENS, localKey: KEY, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-approve"));
    expect((await screen.findByTestId("bulk-approve-skipped")).textContent).toContain("1 of 2 selected items are not in the list");
    expect(screen.getByText("Approve into memory 1 item?")).toBeTruthy();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() =>
      expect(onDone).toHaveBeenCalledWith("approve into memory: 1 of 2 items", [
        { id: "q_w1", reason: "wrong decryption key for this quarantine envelope" },
      ]),
    );
    expect(vi.mocked(api.bulkReview).mock.calls[0]?.[2].map((entry) => entry.quarantine_id)).toEqual(["q_w2"]);
  });

  it("sends nothing when no item decrypts, and drops a list made for another selection", async () => {
    vi.mocked(crypto.decryptEnvelope).mockRejectedValueOnce(new Error("boom"));
    const onDone = vi.fn();
    const props = { tokens: TOKENS, localKey: KEY, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() };
    const view = render(createElement(BulkBar, { ...props, items: [writes[0]!] }));
    fireEvent.click(screen.getByTestId("bulk-approve"));
    await waitFor(() =>
      expect(onDone).toHaveBeenCalledWith("approve into memory: 0 of 1 items", [{ id: "q_w1", reason: "The request failed." }]),
    );
    fireEvent.click(screen.getByTestId("bulk-approve"));
    await screen.findByTestId("bulk-approve-list");
    view.rerender(createElement(BulkBar, { ...props, items: writes }));
    expect(screen.queryByTestId("bulk-approve-list")).toBeNull();
    expect(screen.queryByTestId("bulk-confirm")).toBeNull();
    expect(api.bulkReview).not.toHaveBeenCalled();
  });

  it("needs an imported key for approval and respects the router limit", () => {
    const view = render(createElement(BulkBar, { items: writes, tokens: TOKENS, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId<HTMLButtonElement>("bulk-approve").disabled).toBe(true);
    expect(screen.getByTestId<HTMLButtonElement>("bulk-scan").disabled).toBe(true);
    expect(screen.getByTestId("bulk-hint").textContent).toContain("import the decryption key in an item or give the review agent credential");
    view.rerender(createElement(BulkBar, { items: writes, tokens: SESSION, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId("bulk-hint").textContent).toContain("To approve or scan a set, give the review agent credential.");
    expect(screen.getByTestId("bulk-hint").textContent).not.toContain("import the decryption key");
    const many = Array.from({ length: 51 }, (_unused, index) => item(`q_m${index}`));
    view.rerender(createElement(BulkBar, { items: many, tokens: TOKENS, localKey: KEY, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.getByTestId<HTMLButtonElement>("bulk-approve").disabled).toBe(true);
    expect(screen.getByTestId<HTMLButtonElement>("bulk-reject").disabled).toBe(true);
    expect(screen.getByTestId<HTMLButtonElement>("bulk-postpone").disabled).toBe(true);
    expect(screen.getByTestId("bulk-hint").textContent).toContain("One request takes at most 50 items.");
  });

  it("postpones the set with one request, cancels, and clears", async () => {
    vi.mocked(api.bulkReview).mockResolvedValue(
      response("postpone", [
        { quarantine_id: "q_e1", ok: false, status: 409, error: "quarantine_review_changed", message: "changed" },
        ok("q_e2"),
      ]),
    );
    const onDone = vi.fn();
    const onClear = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: TOKENS, onDone, onClear, onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-postpone"));
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("bulk-confirm")).toBeNull();
    fireEvent.click(screen.getByTestId("bulk-postpone"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.bulkReview).toHaveBeenCalledExactlyOnceWith(TOKENS, "postpone", snapshots(events));
    expect(onDone.mock.calls[0]?.[0]).toBe("postpone: 1 of 2 items");
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(onClear).toHaveBeenCalled();
  });

  it("approves a set that the review agent decrypts", async () => {
    vi.mocked(agent.decryptWithReviewAgentKeyId).mockImplementation((envelope) =>
      Promise.resolve({ decrypted: plaintext((envelope as unknown as { id: string }).id), keyId: "b".repeat(64) }),
    );
    vi.mocked(api.bulkReview).mockResolvedValue(response("approve", [ok("q_w1"), ok("q_w2")]));
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: writes, tokens: TOKENS, onDone, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    const credential = "c".repeat(32);
    fireEvent.change(screen.getByTestId("bulk-agent-credential"), { target: { value: credential } });
    fireEvent.click(screen.getByTestId("bulk-approve"));
    await screen.findByTestId("bulk-approve-list");
    expect(vi.mocked(agent.decryptWithReviewAgentKeyId).mock.calls.map((call) => call[1])).toEqual([credential, credential]);
    expect(crypto.decryptEnvelope).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("approve into memory: 2 of 2 items", []));
    expect(vi.mocked(api.bulkReview).mock.calls[0]?.[2].map((entry) => "key_id" in entry && entry.key_id)).toEqual([
      "b".repeat(64),
      "b".repeat(64),
    ]);
  });

  it("takes the agent credential for a provider-wrapped item when a key is imported", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue({
      record: writes[0],
      encrypted: { version: 2, id: "q_w1", encryption: { provider: { name: "kms" } } },
    } as unknown as QuarantineItemResponse);
    vi.mocked(agent.decryptWithReviewAgentKeyId).mockResolvedValue({ decrypted: plaintext("q_w1") });
    render(createElement(BulkBar, { items: [writes[0]!], tokens: TOKENS, localKey: KEY, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    const credential = "c".repeat(32);
    fireEvent.change(screen.getByTestId("bulk-agent-credential"), { target: { value: credential } });
    fireEvent.click(screen.getByTestId("bulk-approve"));
    await screen.findByTestId("bulk-approve-list");
    expect(agent.decryptWithReviewAgentKeyId).toHaveBeenCalledWith(expect.anything(), credential);
    expect(crypto.decryptEnvelope).not.toHaveBeenCalled();
  });

  it("offers a scan, and no approval, for a set of blocked recall requests", () => {
    const recalls = [item("q_r1", { kind: "recall_request", reason: "suspicious_query" })];
    render(createElement(BulkBar, { items: recalls, tokens: TOKENS, localKey: KEY, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }));
    expect(screen.queryByTestId("bulk-approve")).toBeNull();
    expect(screen.getByTestId<HTMLButtonElement>("bulk-scan").disabled).toBe(false);
    expect(screen.getByTestId("bulk-agent-credential")).toBeTruthy();
  });

  it("scans the selection again and reports the result", async () => {
    const result = (id: string, would_pass: boolean) => ({
      reevaluated: true as const,
      quarantine_id: id,
      would_pass,
      reevaluation: { would_pass, evaluated_at: "2026-02-01T00:00:00Z", sha256: `fresh-${id}`, scanner_policy: "p", findings: [] },
      scan_findings: [],
    });
    vi.mocked(api.reevaluateItem).mockResolvedValueOnce(result("q_w1", true)).mockRejectedValueOnce(new Error("network"));
    const onReevaluated = vi.fn();
    const onDone = vi.fn();
    render(createElement(BulkBar, { items: writes, tokens: TOKENS, localKey: KEY, onDone, onReevaluated, onClear: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.click(screen.getByTestId("bulk-scan"));
    const text = (await screen.findByTestId("bulk-scan-result")).textContent;
    expect(text).toContain("Scanned 1 of 2 items: 1 pass the current rules.");
    expect(text).toContain("1 item not changed. The request failed.");
    expect(api.reevaluateItem).toHaveBeenCalledWith(TOKENS, "q_w1", plaintext("q_w1"));
    expect(onReevaluated.mock.calls[0]?.[0]).toEqual([expect.objectContaining({ quarantine_id: "q_w1", reevaluation: result("q_w1", true).reevaluation })]);
    expect(onDone).not.toHaveBeenCalled();
    expect(api.bulkReview).not.toHaveBeenCalled();
  });

  it("stops and expires a host session on 401", async () => {
    vi.mocked(api.bulkReview).mockRejectedValue(new api.ApiError(401, "unauthorized", "expired"));
    const onDone = vi.fn();
    const onUnauthorized = vi.fn();
    render(createElement(BulkBar, { items: events, tokens: "host", onDone, onClear: vi.fn(), onUnauthorized }));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
    expect(api.bulkReview).toHaveBeenCalledOnce();
    expect(onDone).not.toHaveBeenCalled();
  });

  it("keeps the selection and its controls when a hardware-key session ends", async () => {
    const ended = new api.ApiError(401, "hardware_key_session_required", "sign in");
    vi.mocked(api.bulkReview).mockRejectedValue(ended);
    const onDone = vi.fn();
    const onUnauthorized = vi.fn();
    render(createElement(BulkBar, { items: writes, tokens: SESSION, localKey: KEY, onDone, onClear: vi.fn(), onUnauthorized }));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledOnce());
    expect(onDone).not.toHaveBeenCalled();
    // The bar is ready for the same action after the new sign-in.
    expect(screen.getByTestId<HTMLButtonElement>("bulk-reject").disabled).toBe(false);
    vi.mocked(api.fetchItem).mockRejectedValueOnce(ended);
    fireEvent.click(screen.getByTestId("bulk-approve"));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId("bulk-approve-list")).toBeNull();
    expect(screen.getByTestId<HTMLButtonElement>("bulk-approve").disabled).toBe(false);
  });

  it("renders nothing without items", () => {
    const { container } = render(
      createElement(BulkBar, { items: [], tokens: TOKENS, onDone: vi.fn(), onClear: vi.fn(), onUnauthorized: vi.fn() }),
    );
    expect(container.innerHTML).toBe("");
  });
});
