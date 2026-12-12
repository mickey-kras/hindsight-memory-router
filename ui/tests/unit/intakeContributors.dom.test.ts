// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminTokens } from "../../src/lib/api";
import { ApiError } from "../../src/lib/http";
import type { IntakeContributor } from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  listIntakeContributors: vi.fn(),
  changeIntakeContributor: vi.fn(),
  createIntakeInvite: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { ContributorsSection } = await import("../../src/components/IntakeContributors");

const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "" };
const CAROL: IntakeContributor = {
  key_id: "carol-1",
  display_name: "<b>Carol</b>",
  sources: ["books", "docs"],
  origin: "database",
  state: "expiring",
  created_at: "2026-09-10T00:00:00Z",
  expires_at: "2026-12-09T00:00:00Z",
  revoked_at: null,
  last_upload_at: "2026-11-30T00:00:00Z",
  uploads: 3,
};
const ANN: IntakeContributor = {
  ...CAROL,
  key_id: "ann-1",
  display_name: null,
  sources: ["books"],
  origin: "file",
  state: "active",
  created_at: null,
  expires_at: null,
  last_upload_at: null,
  uploads: 0,
};
const GONE: IntakeContributor = { ...CAROL, key_id: "dave-1", display_name: null, state: "revoked", revoked_at: "2026-11-01T00:00:00Z" };

const handlers = { onStart: vi.fn(), onError: vi.fn(), onNotice: vi.fn(), onChanged: vi.fn() };

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.listIntakeContributors).mockResolvedValue({ items: [CAROL, ANN, GONE] });
  vi.mocked(api.changeIntakeContributor).mockResolvedValue({ key_id: "carol-1" });
});
afterEach(cleanup);

function renderSection(session: AdminTokens = TOKENS) {
  return render(createElement(ContributorsSection, { session, ...handlers }));
}

describe("ContributorsSection", () => {
  it("lists each key with its state and expiry as plain text, and warns about keys that need attention", async () => {
    const { container } = renderSection();
    const row = await screen.findByTestId("intake-contributor-carol-1");
    expect(row.textContent).toContain("<b>Carol</b>");
    expect(container.querySelector("[data-testid=intake-contributors] b")).toBeNull();
    expect(screen.getByTestId("intake-contributor-state-carol-1").textContent).toBe("expires soon");
    expect(screen.getByTestId("intake-contributor-expiry-carol-1").textContent).toContain("expires");
    expect(row.textContent).toContain("books, docs");
    expect(row.textContent).toContain("3 uploads");
    expect(screen.getByTestId("intake-contributors-warning").textContent).toContain("1 key");
    expect(screen.getByTestId("intake-contributor-expiry-ann-1").textContent).toBe("no expiry");
    expect(screen.getByTestId("intake-contributor-expiry-dave-1").textContent).toContain("revoked");
  });

  it("offers the actions only for a database key that is not revoked", async () => {
    renderSection();
    await screen.findByTestId("intake-contributor-carol-1");
    expect(screen.getByTestId("intake-contributor-renew-carol-1")).toBeTruthy();
    expect(screen.getByTestId("intake-contributor-revoke-carol-1")).toBeTruthy();
    for (const id of ["ann-1", "dave-1"]) {
      expect(screen.queryByTestId(`intake-contributor-renew-${id}`)).toBeNull();
      expect(screen.queryByTestId(`intake-contributor-revoke-${id}`)).toBeNull();
    }
    expect(screen.getByTestId("intake-contributor-ann-1").textContent).toContain("source file");
  });

  it("renews a key and reloads the list", async () => {
    renderSection();
    fireEvent.click(await screen.findByTestId("intake-contributor-renew-carol-1"));
    await waitFor(() => expect(handlers.onNotice).toHaveBeenCalledWith("carol-1: renewed"));
    expect(api.changeIntakeContributor).toHaveBeenCalledWith(TOKENS, "carol-1", "renew");
    expect(handlers.onChanged).toHaveBeenCalled();
    await waitFor(() => expect(api.listIntakeContributors).toHaveBeenCalledTimes(2));
  });

  it("asks before a revoke", async () => {
    renderSection();
    fireEvent.click(await screen.findByTestId("intake-contributor-revoke-carol-1"));
    expect(api.changeIntakeContributor).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("intake-contributor-cancel-carol-1"));
    expect(screen.queryByTestId("intake-contributor-confirm-carol-1")).toBeNull();
    fireEvent.click(screen.getByTestId("intake-contributor-revoke-carol-1"));
    fireEvent.click(screen.getByTestId("intake-contributor-confirm-carol-1"));
    await waitFor(() => expect(api.changeIntakeContributor).toHaveBeenCalledWith(TOKENS, "carol-1", "revoke"));
    await waitFor(() => expect(handlers.onNotice).toHaveBeenCalledWith("carol-1: revoked"));
  });

  it("shows a refused action like the other errors", async () => {
    const refused = new ApiError(404, "intake_contributor_not_found", "no database contributor with this ID");
    vi.mocked(api.changeIntakeContributor).mockRejectedValue(refused);
    renderSection();
    fireEvent.click(await screen.findByTestId("intake-contributor-renew-carol-1"));
    await waitFor(() => expect(handlers.onError).toHaveBeenCalledWith(refused, "could not renew the key"));
    expect(handlers.onNotice).not.toHaveBeenCalled();
  });

  it("disables the actions without a review token", async () => {
    renderSection({ read: "r", review: "", cleanup: "" });
    const renew = await screen.findByTestId("intake-contributor-renew-carol-1");
    expect((renew as HTMLButtonElement).disabled).toBe(true);
  });

  it("makes an invite for a name and sources, and shows the string one time", async () => {
    vi.mocked(api.listIntakeContributors).mockResolvedValue({ items: [], upload_sources: ["books", "docs"] });
    vi.mocked(api.createIntakeInvite).mockResolvedValue({
      invite_id: "ab12",
      invite: "mri1.example",
      expires_at: "2026-12-02T00:00:00Z",
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    renderSection();
    fireEvent.click(await screen.findByTestId("intake-invite-open"));
    const create = screen.getByTestId<HTMLButtonElement>("intake-invite-create");
    // A name and one source or more are necessary.
    expect(create.disabled).toBe(true);
    fireEvent.change(screen.getByTestId("intake-invite-name"), { target: { value: "  Carol Reader " } });
    expect(create.disabled).toBe(true);
    fireEvent.click(screen.getByTestId("intake-invite-source-docs"));
    fireEvent.click(screen.getByTestId("intake-invite-source-books"));
    fireEvent.click(screen.getByTestId("intake-invite-source-books"));
    fireEvent.click(create);
    await waitFor(() => expect(api.createIntakeInvite).toHaveBeenCalledWith(TOKENS, "Carol Reader", ["docs"]));
    const shown = await screen.findByTestId<HTMLTextAreaElement>("intake-invite-string");
    expect(shown.value).toBe("mri1.example");
    expect(screen.getByTestId("intake-invite-result").textContent).toContain("memory-router-intake join");
    fireEvent.click(screen.getByTestId("intake-invite-copy"));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("mri1.example"));
    await waitFor(() => expect(screen.getByTestId("intake-invite-copy").textContent).toBe("Copied"));
    fireEvent.click(screen.getByTestId("intake-invite-done"));
    expect(screen.queryByTestId("intake-invite-string")).toBeNull();
    expect(screen.getByTestId("intake-invite-open")).toBeTruthy();
  });

  it("selects the only source, keeps the form after a refusal, and needs a review token", async () => {
    vi.mocked(api.listIntakeContributors).mockResolvedValue({ items: [CAROL], upload_sources: ["books"] });
    const refused = new ApiError(409, "intake_url_not_configured", "set MEMORY_ROUTER_INTAKE_URL to make invites");
    vi.mocked(api.createIntakeInvite).mockRejectedValue(refused);
    const { unmount } = renderSection();
    fireEvent.click(await screen.findByTestId("intake-invite-open"));
    fireEvent.change(screen.getByTestId("intake-invite-name"), { target: { value: "Dan" } });
    fireEvent.submit(screen.getByTestId("intake-invite-form"));
    await waitFor(() => expect(handlers.onError).toHaveBeenCalledWith(refused, "could not make the invite"));
    expect(api.createIntakeInvite).toHaveBeenCalledWith(TOKENS, "Dan", ["books"]);
    expect(screen.getByTestId("intake-invite-form")).toBeTruthy();
    fireEvent.click(screen.getByTestId("intake-invite-cancel"));
    expect(screen.queryByTestId("intake-invite-form")).toBeNull();
    unmount();
    renderSection({ read: "r", review: "", cleanup: "" });
    expect((await screen.findByTestId<HTMLButtonElement>("intake-invite-open")).disabled).toBe(true);
  });

  it("renders nothing without contributors, and stays quiet when the router has no intake", async () => {
    vi.mocked(api.listIntakeContributors).mockResolvedValue({ items: [] });
    const { unmount } = renderSection();
    await waitFor(() => expect(api.listIntakeContributors).toHaveBeenCalled());
    expect(screen.queryByTestId("intake-contributors")).toBeNull();
    unmount();
    vi.mocked(api.listIntakeContributors).mockRejectedValue(new ApiError(404, "admin_endpoint_not_found", "not found"));
    renderSection();
    await waitFor(() => expect(api.listIntakeContributors).toHaveBeenCalledTimes(2));
    expect(handlers.onError).not.toHaveBeenCalled();
  });
});
