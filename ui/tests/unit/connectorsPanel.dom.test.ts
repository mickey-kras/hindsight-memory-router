// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminTokens } from "../../src/lib/api";
import type { ConnectorFamily } from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  listConnectors: vi.fn(),
  revokeConnector: vi.fn(),
  revokeAllConnectors: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { ConnectorsPanel } = await import("../../src/components/ConnectorsPanel");

const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "" };
const USED: ConnectorFamily = {
  family_id: "A".repeat(22),
  client_id: "mrc_claude",
  client_name: "<b>Claude</b>",
  principal: "claude-ai",
  scopes: ["memory.read", "memory.write"],
  created_at_ms: Date.UTC(2026, 11, 1),
  expires_at_ms: Date.UTC(2026, 11, 31),
  first_used_at_ms: Date.UTC(2026, 11, 2),
};
const UNUSED: ConnectorFamily = { ...USED, family_id: "B".repeat(22), client_name: "ChatGPT", principal: "chatgpt", first_used_at_ms: null };

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.listConnectors).mockResolvedValue({ items: [USED, UNUSED] });
});
afterEach(cleanup);

describe("ConnectorsPanel", () => {
  it("lists the connections as text and revokes one", async () => {
    const onChanged = vi.fn();
    render(createElement(ConnectorsPanel, { session: TOKENS, onUnauthorized: vi.fn(), onChanged }));
    const used = await screen.findByTestId(`connector-${USED.family_id}`);
    expect(used.textContent).toContain("<b>Claude</b> as claude-ai");
    expect(used.textContent).toContain("memory.read, memory.write");
    expect(used.textContent).toContain("first used");
    expect(used.querySelector("b")).toBeNull();
    expect(screen.getByTestId(`connector-${UNUSED.family_id}`).textContent).toContain("never used");

    vi.mocked(api.revokeConnector).mockResolvedValueOnce({ family_id: USED.family_id, status: "revoked" });
    vi.mocked(api.listConnectors).mockResolvedValueOnce({ items: [UNUSED] });
    fireEvent.click(screen.getByTestId(`revoke-connector-${USED.family_id}`));
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(api.revokeConnector).toHaveBeenCalledWith(TOKENS, USED.family_id);
    expect(await screen.findByText("<b>Claude</b> is disconnected")).toBeTruthy();
    await waitFor(() => expect(screen.queryByTestId(`connector-${USED.family_id}`)).toBeNull());
  });

  it("asks once more before the kill switch revokes everything", async () => {
    render(createElement(ConnectorsPanel, { session: TOKENS, onUnauthorized: vi.fn() }));
    await screen.findByTestId(`connector-${USED.family_id}`);
    fireEvent.click(screen.getByTestId("connectors-revoke-all"));
    expect(api.revokeAllConnectors).not.toHaveBeenCalled();
    vi.mocked(api.revokeAllConnectors).mockResolvedValueOnce({ revoked: 2 });
    vi.mocked(api.listConnectors).mockResolvedValueOnce({ items: [] });
    fireEvent.click(screen.getByTestId("connectors-revoke-all-confirm"));
    expect(await screen.findByText("2 connections revoked")).toBeTruthy();
    expect(await screen.findByText("No connection is approved.")).toBeTruthy();
    expect(screen.getByTestId("connectors-revoke-all")).toBeTruthy();
  });

  it("is absent while the edge is off and shows other errors", async () => {
    vi.mocked(api.listConnectors).mockRejectedValueOnce(new api.ApiError(404, "admin_endpoint_not_found", "the public edge is off"));
    const { container } = render(createElement(ConnectorsPanel, { session: TOKENS, onUnauthorized: vi.fn() }));
    await waitFor(() => expect(container.innerHTML).toBe(""));
    cleanup();

    vi.mocked(api.listConnectors).mockRejectedValueOnce(new api.ApiError(503, "unavailable", "try later"));
    render(createElement(ConnectorsPanel, { session: TOKENS, onUnauthorized: vi.fn() }));
    expect(await screen.findByText("unavailable: try later")).toBeTruthy();
  });
});
