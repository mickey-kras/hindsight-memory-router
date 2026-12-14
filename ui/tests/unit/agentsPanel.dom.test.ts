// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminTokens } from "../../src/lib/api";
import type { EnrolledPrincipal } from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  listPrincipals: vi.fn(),
  createPrincipal: vi.fn(),
  changePrincipal: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { AgentsPanel } = await import("../../src/components/AgentsPanel");

const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "" };
const ACTIVE: EnrolledPrincipal = {
  principal_id: "claude-nibbler-ubuntu",
  role: "coding-agent",
  role_known: true,
  state: "active",
  created_by: "hardware_key:ab",
  created_at_ms: Date.UTC(2026, 11, 1),
  updated_at_ms: Date.UTC(2026, 11, 2),
  key_id: "k".repeat(32),
  code_expires_at_ms: null,
};
const PENDING: EnrolledPrincipal = { ...ACTIVE, principal_id: "<b>codex</b>", state: "pending", key_id: null, code_expires_at_ms: Date.UTC(2026, 11, 3) };
const SUSPENDED: EnrolledPrincipal = { ...ACTIVE, principal_id: "grok-macbook", state: "suspended", role: "old", role_known: false };
const REVOKED: EnrolledPrincipal = { ...ACTIVE, principal_id: "gone", state: "revoked", key_id: null };
const CODE = { principal_id: "new-agent", enrolment_code: "mre_" + "a".repeat(32) + "_" + "b".repeat(64), expires_at_ms: Date.UTC(2026, 11, 4) };

function panel(session: Parameters<typeof AgentsPanel>[0]["session"] = "host", onChanged = vi.fn()) {
  return render(createElement(AgentsPanel, { session, onUnauthorized: vi.fn(), onChanged }));
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.listPrincipals).mockResolvedValue({ items: [ACTIVE, PENDING, SUSPENDED, REVOKED], roles: ["coding-agent", "reader"] });
});
afterEach(cleanup);

describe("AgentsPanel", () => {
  it("lists the agents as text with the actions of each state", async () => {
    panel();
    const active = await screen.findByTestId(`agent-${ACTIVE.principal_id}`);
    expect(active.textContent).toContain("claude-nibbler-ubuntu as coding-agent");
    expect(active.textContent).toContain("active");
    const pending = screen.getByTestId(`agent-${PENDING.principal_id}`);
    expect(pending.textContent).toContain("<b>codex</b>");
    expect(pending.querySelector("b")).toBeNull();
    expect(pending.textContent).toContain("a code waits until");
    expect(screen.getByTestId(`agent-${SUSPENDED.principal_id}`).textContent).toContain("the configuration has no role old");
    expect(screen.getByTestId(`agent-resume-${SUSPENDED.principal_id}`)).toBeTruthy();
    expect(screen.queryByTestId(`agent-suspend-${SUSPENDED.principal_id}`)).toBeNull();
    expect(screen.queryByTestId(`agent-revoke-${REVOKED.principal_id}`)).toBeNull();
    expect(screen.queryByTestId(`agent-code-${REVOKED.principal_id}`)).toBeNull();
  });

  it("makes an agent and shows its code one time", async () => {
    const onChanged = vi.fn();
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("denied"));
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    panel("host", onChanged);
    await screen.findByTestId("agent-form");
    const create = screen.getByTestId<HTMLButtonElement>("agent-create");
    expect(create.disabled).toBe(true);
    fireEvent.submit(screen.getByTestId("agent-form"));
    expect(api.createPrincipal).not.toHaveBeenCalled();

    fireEvent.change(screen.getByTestId("agent-name"), { target: { value: " new-agent " } });
    fireEvent.change(screen.getByTestId("agent-role"), { target: { value: "reader" } });
    vi.mocked(api.createPrincipal).mockResolvedValueOnce(CODE);
    fireEvent.submit(screen.getByTestId("agent-form"));
    const shown = await screen.findByTestId<HTMLTextAreaElement>("agent-code");
    expect(api.createPrincipal).toHaveBeenCalledWith("host", "new-agent", "reader");
    expect(shown.value).toBe(CODE.enrolment_code);
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId<HTMLInputElement>("agent-name").value).toBe("");
    fireEvent.focus(shown);

    fireEvent.click(screen.getByTestId("agent-code-copy"));
    await waitFor(() => expect(screen.getByTestId("agent-code-copy").textContent).toBe("Copied"));
    expect(writeText).toHaveBeenCalledWith(CODE.enrolment_code);
    fireEvent.click(screen.getByTestId("agent-code-copy"));
    await waitFor(() => expect(screen.getByTestId("agent-code-copy").textContent).toBe("Copy"));
    fireEvent.click(screen.getByTestId("agent-code-done"));
    expect(screen.queryByTestId("agent-code-result")).toBeNull();
  });

  it("gives a new code, changes a state, and asks once more before a revocation", async () => {
    panel();
    await screen.findByTestId(`agent-${ACTIVE.principal_id}`);
    vi.mocked(api.changePrincipal).mockResolvedValueOnce({ ...CODE, principal_id: ACTIVE.principal_id });
    fireEvent.click(screen.getByTestId(`agent-code-${ACTIVE.principal_id}`));
    expect(await screen.findByTestId("agent-code-result")).toBeTruthy();
    expect(api.changePrincipal).toHaveBeenLastCalledWith("host", ACTIVE.principal_id, "code");

    vi.mocked(api.changePrincipal).mockResolvedValue({ principal_id: ACTIVE.principal_id, state: "suspended" });
    fireEvent.click(screen.getByTestId(`agent-suspend-${ACTIVE.principal_id}`));
    await waitFor(() => expect(screen.queryByTestId("agent-code-result")).toBeNull());
    expect(api.changePrincipal).toHaveBeenLastCalledWith("host", ACTIVE.principal_id, "suspend");
    fireEvent.click(screen.getByTestId(`agent-resume-${SUSPENDED.principal_id}`));
    await waitFor(() => expect(api.changePrincipal).toHaveBeenLastCalledWith("host", SUSPENDED.principal_id, "resume"));

    await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>(`agent-revoke-${ACTIVE.principal_id}`).disabled).toBe(false));
    fireEvent.click(screen.getByTestId(`agent-revoke-${ACTIVE.principal_id}`));
    expect(api.changePrincipal).toHaveBeenCalledTimes(3);
    fireEvent.click(screen.getByTestId(`agent-revoke-confirm-${ACTIVE.principal_id}`));
    await waitFor(() => expect(api.changePrincipal).toHaveBeenLastCalledWith("host", ACTIVE.principal_id, "revoke"));
    await screen.findByTestId(`agent-revoke-${ACTIVE.principal_id}`);

    vi.mocked(api.changePrincipal).mockRejectedValueOnce(new api.ApiError(409, "principal_state_conflict", "the principal is revoked"));
    fireEvent.click(screen.getByTestId(`agent-suspend-${ACTIVE.principal_id}`));
    expect(await screen.findByText("principal_state_conflict: the principal is revoked")).toBeTruthy();
  });

  it("is read-only with console admin tokens", async () => {
    panel(TOKENS);
    await screen.findByTestId(`agent-${ACTIVE.principal_id}`);
    expect(screen.getByTestId<HTMLButtonElement>(`agent-code-${ACTIVE.principal_id}`).disabled).toBe(true);
    expect(screen.getByTestId<HTMLInputElement>("agent-name").disabled).toBe(true);
    expect(screen.getByText("Changes need the principals token of the admin API.")).toBeTruthy();
  });

  it("is absent without principal mode, shows other errors, and names a missing role list", async () => {
    vi.mocked(api.listPrincipals).mockRejectedValueOnce(new api.ApiError(404, "admin_endpoint_not_found", "principal mode is off"));
    const { container } = panel();
    await waitFor(() => expect(container.innerHTML).toBe(""));
    cleanup();

    const onUnauthorized = vi.fn();
    vi.mocked(api.listPrincipals).mockRejectedValueOnce(new api.ApiError(401, "unauthorized", "sign in"));
    render(createElement(AgentsPanel, { session: "host", onUnauthorized }));
    expect(await screen.findByText("unauthorized: sign in")).toBeTruthy();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    cleanup();

    vi.mocked(api.listPrincipals).mockRejectedValueOnce(new Error("offline"));
    panel();
    expect(await screen.findByText("could not list the agents")).toBeTruthy();
    cleanup();

    vi.mocked(api.listPrincipals).mockResolvedValueOnce({ items: [], roles: [] });
    panel();
    expect(await screen.findByText("No agent is enrolled.")).toBeTruthy();
    expect(screen.getByText(/The configuration has no role/)).toBeTruthy();
    expect(screen.queryByTestId("agent-form")).toBeNull();
  });
});
