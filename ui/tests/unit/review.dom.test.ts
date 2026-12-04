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

  it("names review outcomes differently from the blocked lists", () => {
    render(createElement(StatsBar, { stats: { ...STATS, reviewed_allowed_items: 4, reviewed_blocked_items: 7 } }));
    expect(screen.getByTestId("reviewed").textContent).toBe("Reviewed:kept 4 / dropped 7");
    expect(screen.getByText("kept 4").getAttribute("title")).toContain("reviewed_allowed");
    expect(screen.getByText("dropped 7").getAttribute("title")).toContain("reviewed_blocked");
    const labels = [...screen.getByTestId("stats").querySelectorAll("dt")].map((label) => label.textContent);
    expect(labels).not.toContain("Blocked");
    expect(labels).not.toContain("Allowed");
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

  const headers = () => screen.getAllByRole("columnheader").map((header) => header.textContent);
  const summaries = () => screen.getAllByTestId("queue-summary").map((summary) => summary.textContent);

  it("drops the group header columns and shows a summary in place of the ID", () => {
    const listed = [
      item("q_retain_0123456789abcdef", { bank_id: "cloud" }),
      item("q_security_0123456789abcdef", {
        kind: "security_event", reason: "denied_endpoint", writer_id: undefined, audit_summary: "Denied: POST /unmatched",
      }),
    ];
    render(createElement(QueueView, { ...base, items: listed }));
    expect(headers()).toEqual(["Item", "Age", "Size"]);
    expect(screen.getAllByTestId("queue-group")[0]?.textContent).toContain("retain · suspicious content · alice");
    // The header has the kind and the writer; the row keeps what differs.
    expect(summaries()[0]).toMatch(/^cloud · held /);
    expect(summaries()[1]).toMatch(/^Denied: POST \/unmatched · held /);
    expect(screen.getByTestId("queue").textContent).not.toContain("retain…89abcdef");
    expect(screen.getByTestId("row-q_retain_0123456789abcdef").querySelector("td[title]")?.getAttribute("title")).toBe(
      "q_retain_0123456789abcdef",
    );
    fireEvent.click(screen.getByLabelText(/Group by/));
    expect(headers()).toEqual(["Item", "Reason", "Age", "Size"]);
    expect(summaries()[0]).toMatch(/^alice write · cloud · held /);
    expect(summaries()[1]).toMatch(/^Security event · Denied: POST \/unmatched · held /);
    expect(screen.getByTestId("card-q_retain_0123456789abcdef").textContent).toContain("alice write · cloud");
  });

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
    expect(screen.queryByTestId("bulk-scope-note")).toBeNull();
    fireEvent.click(screen.getAllByText("select group")[0] as HTMLElement);
    expect([...(onChange.mock.lastCall?.[0] as Set<string>)]).toEqual(["q_b"]);
    rerender(createElement(QueueView, { ...base, items, bulk: { selected: new Set(["q_b"]), onChange } }));
    expect(screen.getByLabelText<HTMLInputElement>("select q_a for bulk review").disabled).toBe(true);
    // The reason is on the page, not only in a tooltip.
    expect(screen.getByTestId("bulk-scope-note").textContent).toContain("one kind, reason, and writer at a time");
    expect(screen.getByTestId("bulk-scope-note").textContent).toContain("select group");
    fireEvent.click(screen.getByLabelText(/Group by/));
    expect(screen.getByTestId("bulk-scope-note").textContent).not.toContain("select group");
    fireEvent.click(screen.getByLabelText(/Group by/));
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
    expect(rows[0]?.textContent).toContain("alice write");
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
    fireEvent.click(screen.getByText("Clear selection"));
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
