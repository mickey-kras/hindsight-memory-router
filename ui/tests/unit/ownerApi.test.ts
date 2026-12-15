import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { changeOwnedAgent, createOwnedAgent, createOwnedBank, decideOwnerItem, ownedAgents, ownerOverview, ownerQueue } from "../../src/lib/ownerApi";
import type { PersonSession } from "../../src/lib/personLogin";
import type { QuarantineItemSummary } from "../../src/lib/types";

const SESSION: PersonSession = { kind: "person", token: "mrh_token", principalId: "human-alice", expiresAt: 0 };
const ITEM = { quarantine_id: "q_item_0000000000000000", sha256: "a".repeat(64) } as QuarantineItemSummary;

function sent(): { url: string; method: string | undefined; body: unknown; authorization: string } {
  const [url, init] = vi.mocked(fetch).mock.calls.at(-1) as [string, RequestInit];
  const headers = init.headers as Record<string, string>;
  return { url, method: init.method, body: init.body ? JSON.parse(init.body as string) : undefined, authorization: headers.Authorization ?? "" };
}

beforeEach(() => {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.resolve(new Response(JSON.stringify({ items: ["x"], bank: "b" }), { status: 200 }))),
  );
});
afterEach(() => vi.unstubAllGlobals());

describe("owner API", () => {
  it("reads with the token of the person", async () => {
    await ownerOverview(SESSION);
    expect(sent()).toEqual({ url: "/v1/owner", method: undefined, body: undefined, authorization: "Bearer mrh_token" });
    expect(await ownedAgents(SESSION)).toEqual(["x"]);
    expect(sent().url).toBe("/v1/owner/agents");
    expect((await ownerQueue(SESSION)).items).toEqual(["x"]);
    expect(sent().url).toBe("/v1/owner/quarantine/queue?offset=0");
    await ownerQueue(SESSION, 100);
    expect(sent().url).toBe("/v1/owner/quarantine/queue?offset=100");
  });

  it("makes a bank and an agent", async () => {
    await createOwnedBank(SESSION, "notes");
    expect(sent()).toMatchObject({ url: "/v1/owner/banks", method: "POST", body: { name: "notes" } });
    const grants = [{ bank: "human-alice:notes", scopes: ["memory.retain"] }];
    await createOwnedAgent(SESSION, "coder", grants);
    expect(sent()).toMatchObject({ url: "/v1/owner/agents", method: "POST", body: { name: "coder", grants } });
  });

  it("encodes the name of an agent and the ID of an item in the path", async () => {
    await changeOwnedAgent(SESSION, "a/b", "suspend");
    expect(sent()).toMatchObject({ url: "/v1/owner/agents/a%2Fb/suspend", method: "POST", body: {} });
    await decideOwnerItem(SESSION, ITEM, "reject");
    expect(sent()).toMatchObject({
      url: "/v1/owner/quarantine/items/q_item_0000000000000000/reject",
      body: { expected_sha256: "a".repeat(64) },
      authorization: "Bearer mrh_token",
    });
  });
});
