// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../src/lib/http";
import type { OwnedAgent, OwnerOverview } from "../../src/lib/ownerApi";
import type { PersonSession } from "../../src/lib/personLogin";
import type { QuarantineItemSummary } from "../../src/lib/types";

vi.mock("../../src/lib/ownerApi", () => ({
  ownerOverview: vi.fn(),
  ownedAgents: vi.fn(),
  ownerQueue: vi.fn(),
  createOwnedBank: vi.fn(),
  createOwnedAgent: vi.fn(),
  changeOwnedAgent: vi.fn(),
  decideOwnerItem: vi.fn(),
}));
vi.mock("../../src/lib/personLogin", () => ({ personLoginOn: vi.fn(), beginPersonLogin: vi.fn() }));

const api = await import("../../src/lib/ownerApi");
const login = await import("../../src/lib/personLogin");
const { PersonConsole } = await import("../../src/components/PersonConsole");
const { PersonSignIn } = await import("../../src/components/PersonSignIn");

const SESSION: PersonSession = { kind: "person", token: "mrh_token", principalId: "human-alice", expiresAt: Date.now() + 3_600_000 };
const OVERVIEW: OwnerOverview = {
  owner: "human-alice",
  max_agents: 10,
  max_banks: 10,
  banks: [
    { bank: "human-alice:notes", scopes: ["memory.recall", "memory.retain"], owned: true, created_at_ms: 1 },
    { bank: "team", scopes: ["memory.recall"], owned: false, created_at_ms: null },
  ],
};
const AGENT: OwnedAgent = {
  principal_id: "human-alice:coder",
  name: "coder",
  state: "active",
  locked: false,
  grants: [{ bank: "human-alice:notes", scopes: ["memory.retain"] }],
  code_expires_at_ms: null,
};
const AGENTS: OwnedAgent[] = [
  AGENT,
  { ...AGENT, principal_id: "human-alice:new", name: "new", state: "pending", grants: [] },
  { ...AGENT, principal_id: "human-alice:held", name: "held", state: "suspended" },
  { ...AGENT, principal_id: "human-alice:locked", name: "locked", state: "suspended", locked: true },
  { ...AGENT, principal_id: "human-alice:gone", name: "gone", state: "revoked" },
];
const ITEM = {
  quarantine_id: "q_item_0000000000000000",
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  kind: "retain_request",
  reason: "unknown_writer",
  sha256: "a".repeat(64),
  status: "pending",
  postpone_count: 0,
  requarantine_count: 0,
  bank_id: "human-alice:notes",
} as QuarantineItemSummary;
const CODE = { principal_id: "human-alice:laptop", enrolment_code: `mre_${"a".repeat(32)}_${"b".repeat(64)}`, expires_at_ms: Date.UTC(2026, 11, 4) };

function view(onSignedOut = vi.fn(), decisions = true) {
  render(createElement(PersonConsole, { session: SESSION, productName: "Memory Router", theme: "dark", onTheme: vi.fn(), onSignedOut, decisions }));
  return onSignedOut;
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.ownerOverview).mockResolvedValue(OVERVIEW);
  vi.mocked(api.ownedAgents).mockResolvedValue(AGENTS);
  vi.mocked(api.ownerQueue).mockResolvedValue({ items: [ITEM], total: 1 });
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("PersonConsole", () => {
  it("shows only the agents, banks, and items of the person", async () => {
    view();
    expect((await screen.findByTestId("person-bank-human-alice:notes")).textContent).toContain("made by you");
    expect(screen.getByTestId("person-bank-team").textContent).toContain("granted to you");
    expect(screen.getByTestId("person-id").textContent).toBe("Signed in as human-alice");
    expect(screen.getByTestId("person-agent-coder").textContent).toContain("human-alice:notes (memory.retain)");
    expect(screen.getByTestId("person-agent-new").textContent).toContain("no access now");
    expect(screen.getByTestId("person-agent-locked").textContent).toContain("suspended by an admin");
    expect(screen.getByTestId(`person-item-${ITEM.quarantine_id}`).textContent).toContain("retain_request: unknown_writer");
    expect(api.ownerOverview).toHaveBeenCalledWith(SESSION);
  });

  it("gives each state of an agent only its actions", async () => {
    view();
    await screen.findByTestId("person-agent-coder");
    const actions = (name: string) => ["code", "suspend", "resume", "revoke"].filter((action) => screen.queryByTestId(`person-agent-${action}-${name}`));
    expect(actions("coder")).toEqual(["code", "suspend", "revoke"]);
    expect(actions("new")).toEqual(["code", "revoke"]);
    expect(actions("held")).toEqual(["resume", "revoke"]);
    expect(actions("locked")).toEqual([]);
    expect(actions("gone")).toEqual([]);
  });

  it("adds a bank and an agent, and shows the code one time", async () => {
    vi.mocked(api.createOwnedBank).mockResolvedValue({ bank: "human-alice:work" });
    vi.mocked(api.createOwnedAgent).mockResolvedValue(CODE);
    view();
    fireEvent.change(await screen.findByLabelText("Name of the new bank"), { target: { value: "work" } });
    fireEvent.click(screen.getByTestId("person-bank-add"));
    await waitFor(() => expect(api.createOwnedBank).toHaveBeenCalledWith(SESSION, "work"));

    fireEvent.change(screen.getByLabelText("Name of the new agent"), { target: { value: "laptop" } });
    fireEvent.change(screen.getByLabelText("Bank of the new agent"), { target: { value: "team" } });
    await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>("person-agent-add").disabled).toBe(false));
    fireEvent.click(screen.getByTestId("person-agent-add"));

    await waitFor(() => expect(api.createOwnedAgent).toHaveBeenCalledWith(SESSION, "laptop", [{ bank: "team", scopes: ["memory.recall"] }]));
    expect((await screen.findByTestId("person-code")).textContent).toContain(CODE.enrolment_code);
    fireEvent.click(screen.getByText("Hide the code"));
    expect(screen.queryByTestId("person-code")).toBeNull();
  });

  it("revokes an agent only after a second click, and shows a new code", async () => {
    vi.mocked(api.changeOwnedAgent).mockResolvedValue({ principal_id: "human-alice:coder" });
    view();
    fireEvent.click(await screen.findByTestId("person-agent-revoke-coder"));
    expect(api.changeOwnedAgent).not.toHaveBeenCalled();
    expect(screen.getByTestId("person-agent-revoke-coder").textContent).toBe("Revoke now");
    fireEvent.click(screen.getByTestId("person-agent-revoke-coder"));
    await waitFor(() => expect(api.changeOwnedAgent).toHaveBeenCalledWith(SESSION, "coder", "revoke"));
    expect(screen.queryByTestId("person-code")).toBeNull();

    vi.mocked(api.changeOwnedAgent).mockResolvedValue(CODE);
    await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>("person-agent-code-coder").disabled).toBe(false));
    fireEvent.click(screen.getByTestId("person-agent-code-coder"));
    expect((await screen.findByTestId("person-code")).textContent).toContain(CODE.enrolment_code);
  });

  it("postpones at once and rejects only after a second click", async () => {
    vi.mocked(api.decideOwnerItem).mockResolvedValue({});
    view();
    fireEvent.click(await screen.findByTestId(`person-item-postpone-${ITEM.quarantine_id}`));
    await waitFor(() => expect(api.decideOwnerItem).toHaveBeenCalledWith(SESSION, ITEM, "postpone"));
    await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>(`person-item-reject-${ITEM.quarantine_id}`).disabled).toBe(false));
    fireEvent.click(screen.getByTestId(`person-item-reject-${ITEM.quarantine_id}`));
    expect(api.decideOwnerItem).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByTestId(`person-item-reject-${ITEM.quarantine_id}`));
    await waitFor(() => expect(api.decideOwnerItem).toHaveBeenCalledWith(SESSION, ITEM, "reject"));
  });

  it("reads the data again when the person asks", async () => {
    vi.mocked(api.ownerQueue).mockResolvedValueOnce({ items: [], total: 0 });
    view();
    expect((await screen.findByTestId("person-quarantine")).textContent).toContain("No item waits for a decision.");
    fireEvent.click(screen.getByTestId("person-refresh"));
    expect(await screen.findByTestId(`person-item-${ITEM.quarantine_id}`)).toBeTruthy();
    expect(api.ownerOverview).toHaveBeenCalledTimes(2);
  });

  it("shows the next page of the queue without a second copy of an item", async () => {
    const second = { ...ITEM, quarantine_id: "q_item_1111111111111111" };
    vi.mocked(api.ownerQueue).mockResolvedValueOnce({ items: [ITEM], total: 2 });
    view();
    const more = await screen.findByTestId("person-items-more");
    expect(more.textContent).toBe("Show more (1 of 2)");
    vi.mocked(api.ownerQueue).mockResolvedValueOnce({ items: [ITEM, second], total: 2 });
    fireEvent.click(more);
    expect(await screen.findByTestId(`person-item-${second.quarantine_id}`)).toBeTruthy();
    expect(api.ownerQueue).toHaveBeenLastCalledWith(SESSION, 1);
    expect(screen.getAllByTestId(/^person-item-q_/)).toHaveLength(2);
    expect(screen.queryByTestId("person-items-more")).toBeNull();
  });

  it("reports a next page that the router refuses", async () => {
    vi.mocked(api.ownerQueue).mockResolvedValueOnce({ items: [ITEM], total: 2 });
    view();
    const more = await screen.findByTestId("person-items-more");
    vi.mocked(api.ownerQueue).mockRejectedValueOnce(new ApiError(503, "unavailable", "try again"));
    fireEvent.click(more);
    expect(await screen.findByText("unavailable: try again")).toBeTruthy();
  });

  it("has no decision in hardware-key mode, and says why", async () => {
    view(vi.fn(), false);
    expect(await screen.findByTestId(`person-item-${ITEM.quarantine_id}`)).toBeTruthy();
    expect(screen.queryByTestId(`person-item-reject-${ITEM.quarantine_id}`)).toBeNull();
    expect(screen.queryByTestId(`person-item-postpone-${ITEM.quarantine_id}`)).toBeNull();
    expect(screen.getByTestId("person-items-read-only").textContent).toContain("needs a security key");
  });

  it("still shows agents and banks when the router gives no quarantine review", async () => {
    vi.mocked(api.ownerQueue).mockRejectedValue(new ApiError(404, "not_found", "not found"));
    vi.mocked(api.ownedAgents).mockResolvedValue([]);
    vi.mocked(api.ownerOverview).mockResolvedValue({ ...OVERVIEW, banks: [] });
    view();
    expect((await screen.findByTestId("person-quarantine")).textContent).toContain("This router gives you no quarantine review.");
    expect(screen.getByTestId("person-banks").textContent).toContain("You have no bank.");
    expect(screen.getByTestId("person-agents").textContent).toContain("You have no agent.");
    expect(screen.queryByTestId("person-agent-add")).toBeNull();
  });

  it("shows an error of the router and lets the person dismiss it", async () => {
    vi.mocked(api.createOwnedBank).mockRejectedValue(new ApiError(409, "owner_limit", "too many banks"));
    vi.mocked(api.ownerQueue).mockResolvedValue({ items: [], total: 0 });
    view();
    expect((await screen.findByTestId("person-quarantine")).textContent).toContain("No item waits for a decision.");
    fireEvent.change(screen.getByLabelText("Name of the new bank"), { target: { value: "work" } });
    fireEvent.click(screen.getByTestId("person-bank-add"));
    expect(await screen.findByText("owner_limit: too many banks")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("dismiss"));
    expect(screen.queryByText("owner_limit: too many banks")).toBeNull();
  });

  it("reports a failure that is not from the router", async () => {
    vi.mocked(api.ownerOverview).mockRejectedValue(new Error("boom"));
    view();
    expect(await screen.findByText("the request did not complete")).toBeTruthy();
  });

  it.each([
    ["the overview", () => vi.mocked(api.ownerOverview).mockRejectedValue(new ApiError(401, "unauthorized", "no"))],
    ["the queue", () => vi.mocked(api.ownerQueue).mockRejectedValue(new ApiError(401, "unauthorized", "no"))],
  ])("asks for a new sign-in when the router refuses the token for %s", async (_name, arrange) => {
    arrange();
    const onSignedOut = view();
    await waitFor(() => expect(onSignedOut).toHaveBeenCalledWith("Your session ended. Sign in again."));
  });

  it("signs out when the person asks, and when the session ends", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const onSignedOut = view();
    fireEvent.click(await screen.findByTestId("person-sign-out"));
    expect(onSignedOut).toHaveBeenLastCalledWith();
    vi.advanceTimersByTime(3_600_001);
    expect(onSignedOut).toHaveBeenLastCalledWith("Your session ended. Sign in again.");
  });
});

describe("PersonSignIn", () => {
  it("shows nothing unless the router has the login of a person on", async () => {
    vi.mocked(login.personLoginOn).mockResolvedValue(false);
    const { container } = render(createElement(PersonSignIn, {}));
    await waitFor(() => expect(login.personLoginOn).toHaveBeenCalled());
    expect(container.innerHTML).toBe("");
  });

  it("goes to the identity provider", async () => {
    vi.mocked(login.personLoginOn).mockResolvedValue(true);
    vi.mocked(login.beginPersonLogin).mockResolvedValue("https://id.example/authorize");
    const navigate = vi.fn();
    render(createElement(PersonSignIn, { navigate, error: "Your session ended. Sign in again." }));
    expect(await screen.findByText("Your session ended. Sign in again.")).toBeTruthy();
    fireEvent.click(screen.getByTestId("person-sign-in-button"));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://id.example/authorize"));
  });

  it.each([
    [new ApiError(400, "invalid_human_login", "invalid redirect"), "invalid_human_login: invalid redirect"],
    [new Error("boom"), "the sign-in did not start"],
  ])("shows why the sign-in did not start", async (failure, text) => {
    vi.mocked(login.personLoginOn).mockResolvedValue(true);
    vi.mocked(login.beginPersonLogin).mockRejectedValue(failure);
    render(createElement(PersonSignIn, { navigate: vi.fn() }));
    fireEvent.click(await screen.findByTestId("person-sign-in-button"));
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.getByTestId<HTMLButtonElement>("person-sign-in-button").disabled).toBe(false);
  });
});
