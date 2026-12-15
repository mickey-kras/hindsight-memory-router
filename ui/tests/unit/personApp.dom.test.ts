// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PersonSession } from "../../src/lib/personLogin";

vi.mock("../../src/lib/personLogin", () => ({
  completePersonLogin: vi.fn(),
  personLoginOn: vi.fn(),
  beginPersonLogin: vi.fn(),
  signOutPerson: vi.fn(),
}));
vi.mock("../../src/lib/ownerApi", () => ({
  ownerOverview: vi.fn(),
  ownedAgents: vi.fn(),
  ownerQueue: vi.fn(),
}));

const login = await import("../../src/lib/personLogin");
const owner = await import("../../src/lib/ownerApi");
const { ApiError } = await import("../../src/lib/http");
const { CONFIG_KEY } = await import("../../src/lib/config");
const { default: App } = await import("../../src/App");

const host = globalThis as Record<string, unknown>;
const SESSION: PersonSession = { kind: "person", token: "mrh_token", principalId: "human-alice", expiresAt: Date.now() + 3_600_000 };

beforeEach(() => {
  vi.resetAllMocks();
  sessionStorage.clear();
  delete host[CONFIG_KEY];
  // The router of this test has no hardware-key mode: each probe gets a 404.
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.resolve(new Response(JSON.stringify({ error: "not_found" }), { status: 404 }))),
  );
  vi.mocked(login.personLoginOn).mockResolvedValue(true);
  vi.mocked(login.signOutPerson).mockResolvedValue();
  vi.mocked(owner.ownerOverview).mockResolvedValue({ owner: "human-alice", max_agents: 1, max_banks: 1, banks: [] });
  vi.mocked(owner.ownedAgents).mockResolvedValue([]);
  vi.mocked(owner.ownerQueue).mockResolvedValue({ items: [], total: 0 });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete host[CONFIG_KEY];
});

describe("App with the sign-in of a person", () => {
  it("offers the sign-in below the token form", async () => {
    vi.mocked(login.completePersonLogin).mockResolvedValue(null);
    render(createElement(App));
    expect(await screen.findByTestId("person-sign-in-button")).toBeTruthy();
    expect(screen.getByText("Connect", { selector: "h2" })).toBeTruthy();
    expect(screen.queryByTestId("person-console")).toBeNull();
  });

  it("shows the view of the person after the answer of the identity provider, without a stored token", async () => {
    vi.mocked(login.completePersonLogin).mockResolvedValue(SESSION);
    render(createElement(App));
    expect((await screen.findByTestId("person-id")).textContent).toBe("Signed in as human-alice");
    expect(screen.queryByText("Connect", { selector: "h2" })).toBeNull();
    expect(JSON.stringify(sessionStorage)).not.toContain("mrh_token");
    expect(localStorage).toHaveLength(0);

    fireEvent.click(screen.getByTestId("person-sign-out"));
    expect(await screen.findByTestId("person-sign-in-button")).toBeTruthy();
    expect(login.signOutPerson).toHaveBeenCalledWith(SESSION);
    expect(screen.queryByTestId("person-console")).toBeNull();
  });

  it("returns to the sign-in with a reason when the router refuses the token", async () => {
    vi.mocked(login.completePersonLogin).mockResolvedValue(SESSION);
    vi.mocked(owner.ownerOverview).mockRejectedValue(new ApiError(401, "unauthorized", "no"));
    render(createElement(App));
    expect(await screen.findByText("Your session ended. Sign in again.")).toBeTruthy();
    expect(login.signOutPerson).not.toHaveBeenCalled();
  });

  it("shows why a sign-in did not complete", async () => {
    vi.mocked(login.completePersonLogin).mockRejectedValue(new ApiError(0, "invalid_login", "the sign-in answer does not match this page"));
    render(createElement(App));
    expect(await screen.findByText(/the sign-in answer does not match this page/)).toBeTruthy();
  });

  it("has no sign-in of a person in a console that the host signs in", async () => {
    host[CONFIG_KEY] = { auth: "host" };
    render(createElement(App));
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(login.completePersonLogin).not.toHaveBeenCalled();
    expect(screen.queryByTestId("person-sign-in")).toBeNull();
  });
});
