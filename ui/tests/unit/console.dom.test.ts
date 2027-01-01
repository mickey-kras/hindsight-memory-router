// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminSession } from "../../src/lib/api";
import { signInWithKey } from "../../src/lib/hardwareKey";
import type {
  BulkReviewResponse,
  CleanupResponse,
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineQueueResponse,
  QuarantineStats,
} from "../../src/lib/types";

vi.mock("../../src/lib/hardwareKey", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/hardwareKey")>()),
  signInWithKey: vi.fn(),
}));
vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  listQueue: vi.fn(),
  bulkReview: vi.fn(),
  fetchStats: vi.fn(),
  fetchItem: vi.fn(),
  runCleanup: vi.fn(),
  fetchLiveness: vi.fn(),
}));

vi.mock("../../src/lib/quarantineCrypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/quarantineCrypto")>()),
  importDecryptionKeyPem: vi.fn(),
  recipientKeyIdFromPem: vi.fn(),
  decryptEnvelope: vi.fn(),
}));

const api = await import("../../src/lib/api");
const crypto = await import("../../src/lib/quarantineCrypto");
const { CONFIG_KEY } = await import("../../src/lib/config");
const { default: App } = await import("../../src/App");
const { Banner } = await import("../../src/components/Banner");
const { CleanupPanel } = await import("../../src/components/CleanupPanel");
const { ConnectScreen } = await import("../../src/components/ConnectScreen");
const { QueueView } = await import("../../src/components/QueueView");

const host = globalThis as Record<string, unknown>;
const TOKENS = { read: "r", review: "rv", cleanup: "c" };
const UNAUTHORIZED = new api.ApiError(401, "unauthorized", "expired");

const STATS: QuarantineStats = {
  total_items: 9,
  pending_items: 3,
  postponed_items: 1,
  review_side_effect_started_items: 1,
  review_side_effect_completed_items: 1,
  reviewed_allowed_items: 2,
  reviewed_blocked_items: 1,
  superseded_items: 0,
  encrypted_bytes: 2048,
  event_count: 42,
  banks: [],
};

// Answers the mode probe, and the session route with the given body or a 404.
function stubConsoleFetch(sessionBody: Record<string, unknown> | null): void {
  const reply = (body: unknown, status = 200) =>
    Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));
  vi.stubGlobal(
    "fetch",
    vi.fn((input: string | URL | Request) => {
      const url = input instanceof Request ? input.url : input.toString();
      if (!url.endsWith("/auth/console/session")) return reply({ hardware_key_mode: true, postpone_step_up: false });
      return sessionBody === null ? reply({ error: "not_found" }, 404) : reply(sessionBody);
    }),
  );
}

function item(id: string, overrides: Partial<QuarantineItemSummary> = {}): QuarantineItemSummary {
  return {
    quarantine_id: id,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind: "retain_request",
    reason: "suspicious_content",
    sha256: "hash",
    status: "pending",
    postpone_count: 0,
    requarantine_count: 0,
    ...overrides,
  };
}

function queue(items: QuarantineItemSummary[], total = items.length): QuarantineQueueResponse {
  return { items, total };
}

// Feeds the active blocked-writes list in order; the count-only calls for the
// other tabs get an empty page.
function writeList(...responses: Array<() => Promise<QuarantineQueueResponse>>) {
  vi.mocked(api.listQueue).mockImplementation((_tokens, limit, _offset, bucket) => {
    if (bucket !== "write" || limit === 1) return Promise.resolve(queue([]));
    return responses.shift()?.() ?? Promise.resolve(queue([item("q_1")]));
  });
}

function deferred<T>() {
  let resolve: (value: T) => void = () => {};
  let reject: (reason: unknown) => void = () => {};
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

// A row holds a bulk checkbox and one button that opens the item.
function openRow(id: string): void {
  fireEvent.click(within(screen.getByTestId(`row-${id}`)).getByRole("button"));
}

async function openRowWhenListed(id: string): Promise<void> {
  await screen.findByTestId(`row-${id}`);
  openRow(id);
}

beforeEach(() => {
  vi.resetAllMocks();
  sessionStorage.clear();
  vi.mocked(api.fetchLiveness).mockResolvedValue({ status: "alive" });
  vi.mocked(api.fetchStats).mockResolvedValue(STATS);
  vi.mocked(api.listQueue).mockResolvedValue(queue([item("q_1")]));
  vi.mocked(api.fetchItem).mockReturnValue(new Promise(() => {}));
});
afterEach(() => {
  cleanup();
  delete host[CONFIG_KEY];
});

describe("Banner", () => {
  it("announces errors as alerts and other kinds through <output>", () => {
    const { container } = render(createElement("div", null,
      createElement(Banner, { kind: "error", text: "broken" }),
      createElement(Banner, { kind: "ok", text: "done" }),
    ));
    expect(screen.getByRole("alert").textContent).toContain("broken");
    expect(container.querySelector("output")?.textContent).toContain("done");
    expect(screen.queryByLabelText("dismiss")).toBeNull();
  });
});

describe("QueueView", () => {
  const base = {
    selectedId: null, loadingMore: false, onSelect: vi.fn(), onLoadMore: vi.fn(),
    status: "pending" as const, statusCounts: {}, onStatus: vi.fn(), wouldPass: false, onWouldPass: vi.fn(),
    compact: true, decryptedTitles: new Map<string, string>(), expiryWindowDays: 7,
  };
  const open = (id: string) => fireEvent.click(screen.getByTestId(`row-${id}`).querySelector("button[aria-current]") as HTMLElement);

  it("shows the empty state", () => {
    render(createElement(QueueView, { ...base, items: [], total: 0 }));
    expect(screen.getByText("Nothing to review.")).toBeTruthy();
  });

  it("shows the repeats of a security event as a seen count", () => {
    const event = item("q_1", { kind: "security_event", reason: "auth_failed", requarantine_count: 6 });
    const write = item("q_2", { requarantine_count: 6 });
    render(createElement(QueueView, { ...base, items: [event, write], total: 2 }));
    expect(screen.getByTestId("row-q_1").textContent).toContain("Seen ×7");
    expect(screen.getByTestId("row-q_2").textContent).toContain("Held again ×6");
  });

  it("selects rows and loads more", () => {
    const onSelect = vi.fn();
    const onLoadMore = vi.fn();
    render(createElement(QueueView, {
      ...base, items: [item("q_1", { writer_id: "w1" }), item("q_2")], total: 5, selectedId: "q_1", onSelect, onLoadMore,
    }));
    expect(screen.getByTestId("row-q_1").dataset["selected"]).toBe("true");
    open("q_2");
    open("q_1");
    expect(onSelect.mock.calls.map(([selected]) => (selected as QuarantineItemSummary).quarantine_id))
      .toEqual(["q_2", "q_1"]);
    fireEvent.click(screen.getByText("Load more (3 remaining)"));
    expect(onLoadMore).toHaveBeenCalledOnce();
  });

  it("disables load more while loading", () => {
    render(createElement(QueueView, { ...base, items: [item("q_1")], total: 2, loadingMore: true }));
    expect(screen.getByTestId<HTMLButtonElement>("load-more").disabled).toBe(true);
    expect(screen.getByText("Loading...")).toBeTruthy();
  });
});

describe("ConnectScreen", () => {
  it("reports a reachable router and submits trimmed tokens", async () => {
    const onConnect = vi.fn();
    render(createElement(ConnectScreen, { onConnect }));
    expect(await screen.findByText("Router reachable")).toBeTruthy();
    fireEvent.submit(screen.getByRole("button", { name: "Connect" }).closest("form") as HTMLFormElement);
    expect(onConnect).not.toHaveBeenCalled();
    fireEvent.change(screen.getByPlaceholderText("MEMORY_ROUTER_ADMIN_READ_TOKEN"), { target: { value: " r " } });
    fireEvent.change(screen.getByPlaceholderText("MEMORY_ROUTER_ADMIN_REVIEW_TOKEN"), { target: { value: " rv " } });
    fireEvent.change(screen.getByPlaceholderText("MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN"), { target: { value: " c " } });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(onConnect).toHaveBeenCalledWith(TOKENS);
  });

  it("reports an unreachable router and hides branding when embedded", async () => {
    vi.mocked(api.fetchLiveness).mockRejectedValue(new Error("down"));
    render(createElement(ConnectScreen, { onConnect: vi.fn(), embed: true }));
    expect(await screen.findByText("Router not reachable on this origin")).toBeTruthy();
    expect(screen.queryByText("Memory Router")).toBeNull();
  });
});

describe("CleanupPanel", () => {
  const DAY = 86_400_000;
  const held: CleanupResponse = {
    dry_run: true, count: 9, encrypted_bytes: 4096,
    by_reason: [
      { reason: "auth_failed", count: 1 },
      // An earlier code has the name of its current code: one choice selects both.
      { reason: "unknown_api_writer", count: 3 },
      { reason: "openclaw_unknown_writer", count: 5 },
    ],
  };
  const mount = (tokens: AdminSession = TOKENS) => {
    const props = { onDone: vi.fn(), onUnauthorized: vi.fn(), onAddToken: vi.fn() };
    render(createElement(CleanupPanel, { tokens, ...props }));
    return props;
  };
  const executions = () => vi.mocked(api.runCleanup).mock.calls.filter((call) => call[1].dry_run === false);

  beforeEach(() => {
    vi.mocked(api.runCleanup).mockImplementation((_tokens, body) => {
      if (body.dry_run === false) return Promise.resolve({ dry_run: false, count: body.expected_count ?? 0, encrypted_bytes: 1024 });
      if (body.older_than !== undefined) return Promise.resolve({ dry_run: true, count: 2, encrypted_bytes: 1024 });
      return Promise.resolve(body.reasons ? { ...held, count: 8 } : held);
    });
  });

  it("counts old items first and deletes exactly what it counted, after a confirmation", async () => {
    const { onDone } = mount();
    const button = await screen.findByTestId("cleanup-execute");
    expect(button.textContent).toBe("Delete 2 items");
    const counted = vi.mocked(api.runCleanup).mock.calls.find((call) => call[1].older_than !== undefined)?.[1];
    expect(counted?.scope).toBe("pending");
    expect(Math.abs(Date.now() - 30 * DAY - Date.parse(counted?.older_than ?? ""))).toBeLessThan(60_000);
    fireEvent.click(button);
    expect(screen.getByTestId("cleanup-confirm-dialog").textContent).toContain("This cannot be undone.");
    expect(executions()).toEqual([]);
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("cleanup-confirm-dialog")).toBeNull();
    fireEvent.click(button);
    fireEvent.click(screen.getByTestId("cleanup-confirm"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("2 items deleted (1.0 KiB)"));
    expect(executions()).toEqual([[TOKENS, { ...counted, dry_run: false, expected_count: 2 }]]);
  });

  it("deletes one type of item, or everything", async () => {
    mount();
    fireEvent.click(screen.getByTestId("cleanup-type"));
    const types = await screen.findByTestId<HTMLSelectElement>("cleanup-reason");
    expect([...types.options].map((option) => option.text)).toEqual(["Unknown API writer (8)", "Authentication failed (1)"]);
    await waitFor(() => expect(screen.getByTestId("cleanup-preview").textContent).toBe("8 items will be deleted."));
    expect(vi.mocked(api.runCleanup)).toHaveBeenLastCalledWith(TOKENS, {
      scope: "pending", reasons: ["unknown_api_writer", "openclaw_unknown_writer"], dry_run: true,
    });
    fireEvent.click(screen.getByTestId("cleanup-all"));
    await waitFor(() => expect(screen.getByTestId("cleanup-preview").textContent).toBe("9 items will be deleted."));
    fireEvent.click(screen.getByTestId("cleanup-execute"));
    expect(screen.getByTestId("cleanup-by-reason").textContent).toBe("Unknown API writer: 8Authentication failed: 1");
  });

  it("selects old items when the age changes, and offers no delete when nothing matches", async () => {
    vi.mocked(api.runCleanup).mockResolvedValue({ dry_run: true, count: 0, encrypted_bytes: 0, by_reason: [] });
    mount();
    fireEvent.click(screen.getByTestId("cleanup-type"));
    expect(await screen.findByText("Nothing is waiting.")).toBeTruthy();
    fireEvent.change(screen.getByTestId("cleanup-days"), { target: { value: "7" } });
    expect(screen.getByTestId<HTMLInputElement>("cleanup-old").checked).toBe(true);
    expect(await screen.findByText("Nothing matches, so there is nothing to delete.")).toBeTruthy();
    expect(screen.queryByTestId("cleanup-execute")).toBeNull();
  });

  it("asks a token session without the cleanup token for it, and counts nothing", () => {
    mount({ ...TOKENS, cleanup: "" });
    expect(screen.getByTestId("token-prompt-cleanup")).toBeTruthy();
    expect(screen.queryByTestId("cleanup-execute")).toBeNull();
    expect(api.runCleanup).not.toHaveBeenCalled();
  });

  it("tells a hardware-key session about the touch and asks for no token", async () => {
    mount({ kind: "hardware", token: "t", expiresAt: "2099-01-01T00:00:00Z", credential: "c", postponeStepUp: false });
    expect(screen.queryByTestId("token-prompt-cleanup")).toBeNull();
    fireEvent.click(await screen.findByTestId("cleanup-execute"));
    expect(screen.getByTestId("cleanup-confirm-dialog").textContent).toContain("Delete asks for a security key touch.");
  });

  it("deletes nothing when the list changed, and counts again", async () => {
    const { onDone } = mount();
    fireEvent.click(await screen.findByTestId("cleanup-execute"));
    const before = vi.mocked(api.runCleanup).mock.calls.length;
    vi.mocked(api.runCleanup).mockRejectedValueOnce(new api.ApiError(409, "quarantine_cleanup_changed", "selection changed after preview"));
    fireEvent.click(screen.getByTestId("cleanup-confirm"));
    const message = await screen.findByText("The list changed, so nothing was deleted. Check the new count.");
    expect(message.getAttribute("title")).toBe("quarantine_cleanup_changed");
    expect(screen.queryByTestId("cleanup-confirm-dialog")).toBeNull();
    await waitFor(() => expect(api.runCleanup).toHaveBeenCalledTimes(before + 3));
    expect(onDone).not.toHaveBeenCalled();
  });

  it("signs out a host session on 401", async () => {
    vi.mocked(api.runCleanup).mockRejectedValue(UNAUTHORIZED);
    const { onUnauthorized } = mount("host");
    expect(await screen.findByText("unauthorized: expired")).toBeTruthy();
    expect(onUnauthorized).toHaveBeenCalled();
  });

  it("reports unexpected failures generically", async () => {
    vi.mocked(api.runCleanup).mockRejectedValue(new Error("network"));
    mount();
    expect(await screen.findByText("could not count the items")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("dismiss"));
    expect(screen.queryByText("could not count the items")).toBeNull();
  });
});

describe("App", () => {
  it("shows invalid host configuration", () => {
    host[CONFIG_KEY] = { auth: "bogus" };
    render(createElement(App));
    expect(screen.getByRole("alert").textContent).toContain("auth must be token or host");
  });

  it("shows the conditions that the router warns about, and none without them", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const quiet = {
      pending_cap_warning_percent: 80,
      principals_near_cap: [],
      expiry_warning_days: 7,
      expiring_items: 0,
      expiring_by_bucket: { write: 0, read: 0, security: 0 },
    };
    vi.mocked(api.fetchStats).mockResolvedValueOnce({ ...STATS, warnings: quiet });
    vi.mocked(api.fetchStats).mockResolvedValueOnce({
      ...STATS,
      warnings: {
        ...quiet,
        principals_near_cap: [{ bucket: "write", principal_id: "claude-code", pending_items: 46, limit: 50, at_cap: false }],
        expiring_items: 4,
        expiring_by_bucket: { write: 3, read: 1, security: 0 },
      },
    });
    render(createElement(App));
    expect(await screen.findByTestId("row-q_1")).toBeTruthy();
    expect(screen.queryByTestId("queue-warnings")).toBeNull();
    expect(screen.queryByTestId("warn-dot")).toBeNull();
    fireEvent.click(screen.getByTestId("refresh"));
    // One strip for the open list; a dot marks each list with a warning.
    const strip = await screen.findByTestId("queue-warnings");
    expect(strip.textContent).toContain("claude-code is near the limit: 46 of 50 pending.");
    expect(strip.textContent).toContain("3 items expire within 7 days.");
    expect(strip.textContent).not.toContain("1 item expires");
    expect(screen.getByTestId("tab-write").querySelector('[data-testid="warn-dot"]')).toBeTruthy();
    expect(screen.getByTestId("tab-read").querySelector('[data-testid="warn-dot"]')).toBeTruthy();
    expect(screen.getByTestId("tab-security").querySelector('[data-testid="warn-dot"]')).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("loads every page of the items that need action", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const started = Array.from({ length: 501 }, (_, index) =>
      item(`q_s${index}`, { status: "review_side_effect_started", created_at: new Date(Date.UTC(2026, 0, 1, 0, index)).toISOString() }),
    );
    vi.mocked(api.listQueue).mockImplementation((_tokens, limit, offset, _bucket, _wouldPass, status) => {
      if (status === "review_side_effect_started") return Promise.resolve(queue(started.slice(offset ?? 0, (offset ?? 0) + (limit ?? 0)), started.length));
      if (status === "review_side_effect_completed") return Promise.resolve(queue([item("q_done", { status })]));
      if (limit === 1) return Promise.resolve(queue([], status === undefined ? 502 : 0));
      return Promise.resolve(queue([]));
    });
    render(createElement(App));
    fireEvent.click(await screen.findByTestId("status-action"));
    expect(await screen.findByTestId("row-q_done")).toBeTruthy();
    const startedOffsets = vi.mocked(api.listQueue).mock.calls.filter((call) => call[5] === "review_side_effect_started").map((call) => call[2]);
    expect(startedOffsets).toEqual([0, 500]);
    expect(screen.getByText(/^502 shown \/ 502 in this list$/)).toBeTruthy();
  });

  it("shows no token form before the router tells the sign-in mode", async () => {
    const answer = deferred<Response>();
    vi.stubGlobal("fetch", vi.fn(() => answer.promise));
    try {
      render(createElement(App));
      expect(screen.getByTestId("mode-check").textContent).toContain("Checking how to sign in...");
      expect(screen.queryByPlaceholderText("MEMORY_ROUTER_ADMIN_READ_TOKEN")).toBeNull();
      answer.resolve(new Response(JSON.stringify({ hardware_key_mode: true, postpone_step_up: false }), { status: 200 }));
      expect(await screen.findByTestId("hardware-login")).toBeTruthy();
      expect(screen.queryByPlaceholderText("MEMORY_ROUTER_ADMIN_READ_TOKEN")).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("offers a retry and no token form when the mode check fails", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("offline"))));
    try {
      render(createElement(App));
      const retry = await screen.findByTestId("mode-retry");
      expect(screen.queryByPlaceholderText("MEMORY_ROUTER_ADMIN_READ_TOKEN")).toBeNull();
      stubConsoleFetch(null);
      fireEvent.click(retry);
      expect(await screen.findByTestId("hardware-login")).toBeTruthy();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps a security key session when the mode check fails", async () => {
    const session = { kind: "hardware", token: `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`, expiresAt: new Date(Date.now() + 600_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    const offline = vi.fn(() => Promise.reject(new TypeError("offline")));
    vi.stubGlobal("fetch", offline);
    try {
      render(createElement(App));
      expect(await screen.findByTestId("row-q_1")).toBeTruthy();
      await waitFor(() => expect(offline).toHaveBeenCalled());
      await act(() => Promise.resolve());
      expect(screen.getByTestId("session-countdown")).toBeTruthy();
      expect(sessionStorage.getItem("mr-console-session")).not.toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("connects with tokens, loads the queue, and disconnects", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(JSON.stringify({ error: "not_found" }), { status: 404 }))));
    render(createElement(App));
    fireEvent.change(await screen.findByPlaceholderText("MEMORY_ROUTER_ADMIN_READ_TOKEN"), { target: { value: "r" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(await screen.findByTestId("row-q_1")).toBeTruthy();
    expect(screen.getByTestId("stats")).toBeTruthy();
    expect(sessionStorage).toHaveLength(1);
    expect(screen.getByTestId("session-card").textContent).toContain("Tokens stay in this tab (sessionStorage).");
    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
    expect(sessionStorage).toHaveLength(0);
    vi.unstubAllGlobals();
  });

  it("resumes a saved token session and explains a 401", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    vi.mocked(api.listQueue).mockRejectedValue(UNAUTHORIZED);
    render(createElement(App));
    expect(await screen.findByText("401 unauthorized - check the read token and its scope")).toBeTruthy();
  });

  it("reports other refresh failures and refreshes on demand", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    vi.mocked(api.listQueue).mockRejectedValueOnce(new api.ApiError(500, "internal", "boom"));
    render(createElement(App));
    expect(await screen.findByText("internal: boom")).toBeTruthy();
    vi.mocked(api.listQueue).mockRejectedValueOnce(new Error("network"));
    fireEvent.click(screen.getByTestId("refresh"));
    expect(await screen.findByText("refresh failed")).toBeTruthy();
    fireEvent.click(screen.getByTestId("refresh"));
    expect(await screen.findByTestId("row-q_1")).toBeTruthy();
    expect(screen.queryByText("refresh failed")).toBeNull();
  });

  it("uses host auth with theme, embed chrome, and host 401 expiry", async () => {
    host[CONFIG_KEY] = { auth: "host", theme: { accent: "#123456" }, chrome: { embed: true } };
    vi.mocked(api.listQueue).mockRejectedValue(UNAUTHORIZED);
    render(createElement(App));
    expect(await screen.findByText("401 unauthorized - sign in through the host, then refresh")).toBeTruthy();
    expect(document.documentElement.style.getPropertyValue("--mr-accent")).toBe("#123456");
    // The host frames the console: no sidebar, no brand, no sign-out.
    expect(screen.queryByText("Disconnect")).toBeNull();
    expect(screen.queryByTestId("session-card")).toBeNull();
    expect(screen.queryByRole("heading", { name: "Memory Router" })).toBeNull();
    expect(screen.getByTestId("tab-write")).toBeTruthy();
  });

  it("toggles cleanup, selects items, and pages through the queue", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    writeList(
      () => Promise.resolve(queue([item("q_1")], 3)),
      () => Promise.resolve(queue([item("q_1"), item("q_2")], 3)),
      () => Promise.reject(new Error("network")),
      () => Promise.reject(new api.ApiError(503, "unavailable", "busy")),
    );
    vi.mocked(api.runCleanup).mockResolvedValue({ dry_run: true, count: 0, encrypted_bytes: 0, by_reason: [] });
    render(createElement(App));
    expect(await screen.findByRole("heading", { name: "Memory Router" })).toBeTruthy();
    fireEvent.click(screen.getByTestId("nav-cleanup"));
    expect(screen.getByTestId("cleanup")).toBeTruthy();
    fireEvent.click(screen.getByTestId("nav-review"));
    expect(screen.queryByTestId("cleanup")).toBeNull();

    await openRowWhenListed("q_1");
    expect(await screen.findByTestId("item-detail")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("close detail"));
    expect(screen.queryByTestId("item-detail")).toBeNull();
    openRow("q_1");
    openRow("q_1");
    expect(screen.queryByTestId("item-detail")).toBeNull();

    fireEvent.click(screen.getByTestId("load-more"));
    expect(await screen.findByTestId("row-q_2")).toBeTruthy();
    fireEvent.click(screen.getByTestId("load-more"));
    expect(await screen.findByText("load more failed")).toBeTruthy();
    fireEvent.click(screen.getByTestId("load-more"));
    expect(await screen.findByText("unavailable: busy")).toBeTruthy();
  });

  it("ignores queue responses for the previous tab and resets its filters", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const lateRefresh = deferred<QuarantineQueueResponse>();
    const lateMore = deferred<QuarantineQueueResponse>();
    const writes: Array<() => Promise<QuarantineQueueResponse>> = [
      () => Promise.resolve(queue([item("q_w1")], 3)),
      () => lateMore.promise,
      () => Promise.resolve(queue([item("q_w1")], 3)),
      () => lateRefresh.promise,
    ];
    const read = queue([item("q_r1", { kind: "recalled_memory", reason: "recalled_suspicious_memory" })]);
    vi.mocked(api.listQueue).mockImplementation((_tokens, limit, _offset, bucket) => {
      if (bucket === "read" && limit !== 1) return Promise.resolve(read);
      if (bucket !== "write" || limit === 1) return Promise.resolve(queue([]));
      return writes.shift()?.() ?? Promise.resolve(queue([item("q_w1")], 3));
    });
    render(createElement(App));
    await openRowWhenListed("q_w1");
    fireEvent.click(screen.getByTestId("filter-open"));
    fireEvent.change(screen.getByLabelText("filter by kind"), { target: { value: "retain_request" } });
    fireEvent.click(screen.getByTestId("load-more"));
    fireEvent.click(screen.getByTestId("tab-read"));
    expect(await screen.findByTestId("row-q_r1")).toBeTruthy();
    expect(screen.queryByTestId("item-detail")).toBeNull();

    fireEvent.click(screen.getByTestId("tab-write"));
    expect(await screen.findByTestId("row-q_w1")).toBeTruthy();
    fireEvent.click(screen.getByTestId("refresh"));
    fireEvent.click(screen.getByTestId("tab-read"));
    expect(await screen.findByTestId("row-q_r1")).toBeTruthy();
    lateMore.resolve(queue([item("q_w2")], 3));
    lateRefresh.resolve(queue([item("q_w3")], 1));
    await waitFor(() => expect(screen.queryByTestId("row-q_w2")).toBeNull());
    expect(screen.queryByTestId("row-q_w3")).toBeNull();
    expect(screen.getByTestId("row-q_r1")).toBeTruthy();
  });

  it("loads only the items that pass the current rules when the filter is on", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    render(createElement(App));
    await screen.findByTestId("row-q_1");
    vi.mocked(api.listQueue).mockClear();
    fireEvent.click(screen.getByTestId("filter-open"));
    fireEvent.click(screen.getByTestId("clean-only"));
    await waitFor(() => expect(api.listQueue).toHaveBeenCalledWith(TOKENS, 100, 0, "write", true, "pending"));
    // The badges of the three lists count every open item; the list and its counts take the filter.
    expect(vi.mocked(api.listQueue).mock.calls.filter((call) => call[4] !== true).map((call) => call[3])).toEqual(["write", "read", "security"]);
  });

  it("keeps the filter when a bulk action ends after the filter changes", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const reject = deferred<BulkReviewResponse>();
    vi.mocked(api.bulkReview).mockReturnValue(reject.promise);
    vi.mocked(api.listQueue).mockResolvedValue(queue([item("q_w1")]));
    render(createElement(App));
    fireEvent.click(await screen.findByLabelText("select q_w1 for bulk review"));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    fireEvent.click(screen.getByTestId("filter-open"));
    fireEvent.click(screen.getByTestId("clean-only"));
    await waitFor(() => expect(api.listQueue).toHaveBeenCalledWith(TOKENS, 100, 0, "write", true, "pending"));
    vi.mocked(api.listQueue).mockClear();
    reject.resolve({ bulk: true, action: "reject", total: 1, succeeded: 1, failed: 0, results: [{ quarantine_id: "q_w1", ok: true, result: {} }] });
    await waitFor(() => expect(api.listQueue).toHaveBeenCalledWith(TOKENS, 100, 0, "write", true, "pending"));
    expect(api.listQueue).not.toHaveBeenCalledWith(TOKENS, 100, 0, "write", false, "pending");
  });

  it("selects a group, shows the bulk result per item, and selects the failed items again", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    vi.mocked(api.listQueue).mockResolvedValue(
      queue([item("q_w1"), item("q_w2"), item("q_w3"), item("q_other", { writer_id: "other" })]),
    );
    vi.mocked(api.bulkReview).mockResolvedValue({
      bulk: true, action: "postpone", total: 3, succeeded: 2, failed: 1,
      results: [
        { quarantine_id: "q_w1", ok: true, result: {} },
        { quarantine_id: "q_w2", ok: false, status: 409, error: "quarantine_review_changed", message: "changed" },
        { quarantine_id: "q_w3", ok: true, result: {} },
      ],
    });
    render(createElement(App));
    await screen.findByTestId("row-q_w1");
    // Groups keep the order of their first item; q_w1 is first.
    fireEvent.click(screen.getAllByTestId("select-group")[0] as HTMLElement);
    for (const id of ["q_w1", "q_w2", "q_w3"]) {
      expect(screen.getByLabelText<HTMLInputElement>(`select ${id} for bulk review`).checked).toBe(true);
    }
    expect(screen.getByLabelText<HTMLInputElement>("select q_other for bulk review").checked).toBe(false);
    fireEvent.click(screen.getByTestId("bulk-postpone"));
    expect(screen.getByTestId("bulk-list").querySelectorAll("li")).toHaveLength(3);
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    const result = await screen.findByTestId("bulk-result");
    expect(result.textContent).toContain("postpone: 2 of 3 items");
    expect(result.querySelectorAll("li")).toHaveLength(1);
    expect(result.querySelector("li [title]")?.getAttribute("title")).toBe("q_w2");
    fireEvent.click(screen.getByTestId("bulk-select-again"));
    expect(screen.queryByTestId("bulk-result")).toBeNull();
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("select q_w2 for bulk review").checked).toBe(true));
    expect(screen.getByLabelText<HTMLInputElement>("select q_w1 for bulk review").checked).toBe(false);
  });

  it("shows the end time that the router gives after a confirmed action renews the session", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 60_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    const renewed = new Date(Date.now() + 900_000).toISOString();
    stubConsoleFetch({ expires_at: renewed, credential: session.credential });
    try {
      render(createElement(App));
      await waitFor(() => expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in 1[45]:/));
      // A reload of the tab starts from the renewed time.
      await waitFor(() => expect(JSON.parse(sessionStorage.getItem("mr-console-session") ?? "{}")).toMatchObject({ token, expiresAt: renewed }));
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("offers only the review agent for an open item in hardware-key mode", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 600_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch({ expires_at: session.expiresAt, credential: session.credential });
    vi.mocked(api.listQueue).mockResolvedValue(queue([item("q_w1")]));
    vi.mocked(api.fetchItem).mockResolvedValue({ record: item("q_w1"), encrypted: { encryption: {} } } as unknown as QuarantineItemResponse);
    try {
      render(createElement(App));
      await openRowWhenListed("q_w1");
      expect(await screen.findByTestId("agent-credential")).toBeTruthy();
      expect(screen.queryByTestId("key-input")).toBeNull();
      expect(screen.queryByTestId("import-key")).toBeNull();
      expect(screen.queryByTestId("use-agent")).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps the renewed end time when an older session answer arrives later", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 60_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch({ expires_at: new Date(Date.now() + 900_000).toISOString(), credential: session.credential });
    try {
      render(createElement(App));
      await waitFor(() => expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in 1[45]:/));
      stubConsoleFetch({ expires_at: session.expiresAt, credential: session.credential });
      fireEvent.click(await screen.findByRole("button", { name: "Refresh" }));
      await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([input]) => (input instanceof Request ? input.url : input.toString()).endsWith("/auth/console/session"))).toBe(true));
      await screen.findByRole("button", { name: "Refresh" });
      expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in 1[45]:/);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("asks the router before it ends a session whose time ran out", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 1500).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch({ expires_at: session.expiresAt, credential: session.credential });
    try {
      render(createElement(App));
      await screen.findByTestId("row-q_1");
      // A confirmed action that failed afterwards renewed the session on the router.
      stubConsoleFetch({ expires_at: new Date(Date.now() + 900_000).toISOString(), credential: session.credential });
      await waitFor(() => expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in 1[45]:/), { timeout: 4000 });
      expect(screen.queryByTestId("session-ended")).toBeNull();
      // The router agrees that the time ran out.
      stubConsoleFetch(null);
      cleanup();
      sessionStorage.setItem("mr-console-session", JSON.stringify({ ...session, expiresAt: new Date(Date.now() + 1500).toISOString() }));
      render(createElement(App));
      expect(await screen.findByTestId("session-ended", undefined, { timeout: 4000 })).toBeTruthy();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("ignores a pending end-time check of the old session after a new sign-in", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 1500).toISOString(), credential: "c".repeat(64), postponeStepUp: false } as const;
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch({ expires_at: session.expiresAt, credential: session.credential });
    const pending = deferred<Response>();
    const next = { ...session, token: `mrhk_${"d".repeat(32)}.${"e".repeat(43)}`, expiresAt: new Date(Date.now() + 900_000).toISOString() };
    vi.mocked(signInWithKey).mockResolvedValue(next);
    try {
      render(createElement(App));
      await screen.findByTestId("row-q_1");
      const answered = vi.mocked(fetch);
      let held = false;
      vi.stubGlobal(
        "fetch",
        vi.fn((input: string | URL | Request, init?: RequestInit) => {
          const url = input instanceof Request ? input.url : input.toString();
          if (!url.endsWith("/auth/console/session") || held) return answered(input, init);
          held = true;
          return pending.promise;
        }),
      );
      await waitFor(() => expect(held).toBe(true), { timeout: 4000 });
      stubConsoleFetch({ expires_at: next.expiresAt, credential: next.credential });
      fireEvent.click(screen.getByTestId("session-sign-in"));
      await waitFor(() => expect(JSON.parse(sessionStorage.getItem("mr-console-session") ?? "{}")).toMatchObject({ token: next.token }));
      pending.resolve(new Response(JSON.stringify({ error: "unauthorized" }), { status: 401, headers: { "content-type": "application/json" } }));
      await new Promise((done) => setTimeout(done, 50));
      expect(screen.queryByTestId("session-ended")).toBeNull();
      expect(JSON.parse(sessionStorage.getItem("mr-console-session") ?? "{}")).toMatchObject({ token: next.token });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("applies the renewed end time when a queue request fails", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 60_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch({ expires_at: new Date(Date.now() + 900_000).toISOString(), credential: session.credential });
    vi.mocked(api.fetchStats).mockRejectedValue(new api.ApiError(500, "internal_error", "boom"));
    try {
      render(createElement(App));
      await waitFor(() => expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in 1[45]:/));
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps the end time from sign-in when the router has no session route", async () => {
    const token = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
    const session = { kind: "hardware", token, expiresAt: new Date(Date.now() + 60_000).toISOString(), credential: "c".repeat(64), postponeStepUp: false };
    sessionStorage.setItem("mr-console-session", JSON.stringify(session));
    stubConsoleFetch(null);
    try {
      render(createElement(App));
      await screen.findByTestId("row-q_1");
      expect(screen.getByTestId("session-countdown").textContent).toMatch(/Session ends in (1:00|0:5\d)/);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("opens the blocked content that a security event names, on its tab", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const event = item("q_event", { kind: "security_event", reason: "suspicious_request" });
    const blocked = item("q_blocked", { kind: "blocked_content", reason: "suspicious_request" });
    vi.mocked(api.listQueue).mockResolvedValue(queue([event]));
    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) =>
      Promise.resolve({ record: id === "q_blocked" ? blocked : event, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse),
    );
    vi.mocked(crypto.importDecryptionKeyPem).mockResolvedValue({} as CryptoKey);
    vi.mocked(crypto.recipientKeyIdFromPem).mockResolvedValue("a".repeat(64));
    vi.mocked(crypto.decryptEnvelope).mockResolvedValue({
      quarantine_id: "q_event",
      payload: { action: "suspicious_request", content_sha256: "c".repeat(64), blocked_content_id: "q_blocked" },
    } as unknown as DecryptedQuarantineObject);
    render(createElement(App));
    await openRowWhenListed("q_event");
    expect(screen.queryByTestId("blocked-content-link")).toBeNull();
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    fireEvent.click(await screen.findByTestId("decrypt"));
    fireEvent.click(await screen.findByTestId("blocked-content-open"));
    await waitFor(() => expect(screen.getByTestId("detail-id").textContent).toContain("q_blocked"));
    // The full page of the Security events tab, not the one-item count request.
    expect(vi.mocked(api.listQueue).mock.calls.some((call) => (call[1] ?? 0) > 1 && call[3] === "security")).toBe(true);

    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) =>
      id === "q_blocked"
        ? Promise.reject(new api.ApiError(404, "quarantine_not_found", "missing"))
        : Promise.resolve({ record: event, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse),
    );
    await openRowWhenListed("q_event");
    fireEvent.click(await screen.findByTestId("decrypt"));
    fireEvent.click(await screen.findByTestId("blocked-content-open"));
    expect(await screen.findByText(/This item no longer exists\./)).toBeTruthy();
  });

  it("drops a linked item that loads after a tab change", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const event = item("q_event", { kind: "security_event", reason: "suspicious_request" });
    const blocked = item("q_blocked", { kind: "blocked_content", reason: "suspicious_request" });
    const linked = deferred<QuarantineItemResponse>();
    vi.mocked(api.listQueue).mockResolvedValue(queue([event]));
    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) =>
      id === "q_blocked" ? linked.promise : Promise.resolve({ record: event, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse),
    );
    vi.mocked(crypto.importDecryptionKeyPem).mockResolvedValue({} as CryptoKey);
    vi.mocked(crypto.recipientKeyIdFromPem).mockResolvedValue("a".repeat(64));
    vi.mocked(crypto.decryptEnvelope).mockResolvedValue({
      quarantine_id: "q_event",
      payload: { action: "suspicious_request", blocked_content_id: "q_blocked" },
    } as unknown as DecryptedQuarantineObject);
    render(createElement(App));
    fireEvent.click(await screen.findByTestId("tab-security"));
    await openRowWhenListed("q_event");
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    fireEvent.click(await screen.findByTestId("decrypt"));
    fireEvent.click(await screen.findByTestId("blocked-content-open"));
    fireEvent.click(screen.getByTestId("tab-read"));
    await act(async () => {
      linked.resolve({ record: blocked, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse);
      await linked.promise;
    });
    // The item belongs on Security events; the Blocked reads tab stays as it is.
    expect(vi.mocked(api.fetchItem).mock.calls.map((call) => call[1])).toEqual(["q_event", "q_blocked"]);
  });

  it("drops a linked item that loads after the host session expired", async () => {
    host[CONFIG_KEY] = { auth: "host" };
    const event = item("q_event", { kind: "security_event", reason: "suspicious_request" });
    const blocked = item("q_blocked", { kind: "blocked_content", reason: "suspicious_request" });
    const linked = deferred<QuarantineItemResponse>();
    vi.mocked(api.listQueue).mockResolvedValue(queue([event]));
    vi.mocked(api.fetchItem).mockImplementation((_tokens, id) =>
      id === "q_blocked" ? linked.promise : Promise.resolve({ record: event, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse),
    );
    vi.mocked(crypto.importDecryptionKeyPem).mockResolvedValue({} as CryptoKey);
    vi.mocked(crypto.recipientKeyIdFromPem).mockResolvedValue("a".repeat(64));
    vi.mocked(crypto.decryptEnvelope).mockResolvedValue({
      quarantine_id: "q_event",
      payload: { action: "suspicious_request", blocked_content_id: "q_blocked" },
    } as unknown as DecryptedQuarantineObject);
    render(createElement(App));
    await openRowWhenListed("q_event");
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    fireEvent.click(await screen.findByTestId("decrypt"));
    fireEvent.click(await screen.findByTestId("blocked-content-open"));
    vi.mocked(api.listQueue).mockRejectedValue(UNAUTHORIZED);
    fireEvent.click(screen.getByTestId("refresh"));
    expect(await screen.findByText("401 unauthorized - sign in through the host, then refresh")).toBeTruthy();
    await act(async () => {
      linked.resolve({ record: blocked, encrypted: { encryption: {} } } as unknown as QuarantineItemResponse);
      await linked.promise;
    });
    // The dropped result opens no detail panel, so nothing loads the item a second time.
    expect(vi.mocked(api.fetchItem).mock.calls.map((call) => call[1])).toEqual(["q_event", "q_blocked"]);
    expect(screen.getByText("401 unauthorized - sign in through the host, then refresh")).toBeTruthy();
  });

  it("refreshes the active tab when a bulk action ends after a tab change", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    const reject = deferred<BulkReviewResponse>();
    vi.mocked(api.bulkReview).mockReturnValue(reject.promise);
    const read = queue([item("q_r1", { kind: "recalled_memory", reason: "recalled_suspicious_memory" })]);
    vi.mocked(api.listQueue).mockImplementation((_tokens, limit, _offset, bucket) => {
      if (limit === 1) return Promise.resolve(queue([]));
      return Promise.resolve(bucket === "read" ? read : queue([item("q_w1")]));
    });
    render(createElement(App));
    fireEvent.click(await screen.findByLabelText("select q_w1 for bulk review"));
    fireEvent.click(screen.getByTestId("bulk-reject"));
    fireEvent.click(screen.getByTestId("bulk-confirm"));
    fireEvent.click(screen.getByTestId("tab-read"));
    expect(await screen.findByTestId("row-q_r1")).toBeTruthy();
    vi.mocked(api.listQueue).mockClear();
    reject.resolve({ bulk: true, action: "reject", total: 1, succeeded: 1, failed: 0, results: [{ quarantine_id: "q_w1", ok: true, result: {} }] });
    await waitFor(() => expect(api.listQueue).toHaveBeenCalledWith(TOKENS, 100, 0, "read", false, "pending"));
    expect(api.listQueue).not.toHaveBeenCalledWith(TOKENS, 100, 0, "write", false, "pending");
    expect(screen.getByTestId("row-q_r1")).toBeTruthy();
    expect(screen.queryByTestId("row-q_w1")).toBeNull();
  });

  it("expires a host session on a 401 while loading more", async () => {
    host[CONFIG_KEY] = { auth: "host" };
    writeList(
      () => Promise.resolve(queue([item("q_1")], 2)),
      () => Promise.reject(UNAUTHORIZED),
    );
    render(createElement(App));
    fireEvent.click(await screen.findByTestId("load-more"));
    expect(await screen.findByText("401 unauthorized - sign in through the host, then refresh")).toBeTruthy();
    expect(screen.queryByTestId("row-q_1")).toBeNull();
  });

  it("ignores host results that arrive after the session expired", async () => {
    host[CONFIG_KEY] = { auth: "host" };
    const first = deferred<QuarantineQueueResponse>();
    const second = deferred<QuarantineQueueResponse>();
    writeList(
      () => first.promise,
      () => Promise.resolve(queue([item("q_1")], 2)),
      () => second.promise,
    );
    vi.mocked(api.fetchStats).mockRejectedValueOnce(UNAUTHORIZED).mockResolvedValue(STATS);
    render(createElement(App));
    expect(await screen.findByText("401 unauthorized - sign in through the host, then refresh")).toBeTruthy();
    first.resolve(queue([item("q_stale")]));
    fireEvent.click(screen.getByTestId("refresh"));
    fireEvent.click(await screen.findByTestId("load-more"));
    vi.mocked(api.fetchStats).mockRejectedValueOnce(UNAUTHORIZED);
    fireEvent.click(screen.getByTestId("refresh"));
    await screen.findByText("401 unauthorized - sign in through the host, then refresh");
    second.reject(new Error("late"));
    second.resolve(queue([item("q_late")]));
    await Promise.resolve();
    expect(screen.queryByTestId("row-q_stale")).toBeNull();
    expect(screen.queryByTestId("row-q_late")).toBeNull();
    expect(screen.queryByText("load more failed")).toBeNull();
  });

  it("shows a notice after cleanup and refreshes the queue", async () => {
    sessionStorage.setItem("mr-admin-tokens", JSON.stringify(TOKENS));
    vi.mocked(api.runCleanup)
      .mockImplementation((_tokens, body) => Promise.resolve({ dry_run: body.dry_run !== false, count: 1, encrypted_bytes: 10 }));
    render(createElement(App));
    await screen.findByTestId("row-q_1");
    fireEvent.click(screen.getByTestId("nav-cleanup"));
    fireEvent.click(await screen.findByTestId("cleanup-execute"));
    fireEvent.click(screen.getByTestId("cleanup-confirm"));
    expect(await screen.findByText("1 item deleted (10 B)")).toBeTruthy();
    // The page of the list, not the count requests.
    expect(vi.mocked(api.listQueue).mock.calls.filter((call) => call[3] === "write" && (call[1] ?? 0) > 1)).toHaveLength(2);
    fireEvent.click(screen.getByLabelText("dismiss"));
    expect(screen.queryByText("1 item deleted (10 B)")).toBeNull();
  });
});
