// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { beginPersonLogin, completePersonLogin, consoleAddress, personLoginOn, signOutPerson, type PersonSession } from "../../src/lib/personLogin";

const PLACE = { origin: "https://console.example", pathname: "/review/", search: "", hash: "" };
const SESSION: PersonSession = { kind: "person", token: "mrh_token", principalId: "human-alice", expiresAt: 0 };

function answer(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function sent(call: number): { url: string; init: RequestInit; body: Record<string, string> } {
  const [url, init] = vi.mocked(fetch).mock.calls[call] as [string, RequestInit];
  return { url, init, body: init.body ? (JSON.parse(init.body as string) as Record<string, string>) : {} };
}

async function begun(): Promise<Record<string, string>> {
  vi.mocked(fetch).mockResolvedValueOnce(answer({ transaction_id: "t".repeat(43), authorization_url: "https://id.example/authorize?x=1" }));
  await beginPersonLogin(PLACE);
  return sent(0).body;
}

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
  sessionStorage.clear();
});
afterEach(() => vi.unstubAllGlobals());

describe("personLoginOn", () => {
  it("is true only when the router says so", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(answer({ console_login: true }));
    expect(await personLoginOn()).toBe(true);
    vi.mocked(fetch).mockResolvedValueOnce(answer({ console_login: false }));
    expect(await personLoginOn()).toBe(false);
    vi.mocked(fetch).mockResolvedValueOnce(answer({ error: "not_found" }, 404));
    expect(await personLoginOn()).toBe(false);
    vi.mocked(fetch).mockRejectedValueOnce(new Error("offline"));
    expect(await personLoginOn()).toBe(false);
  });
});

describe("beginPersonLogin", () => {
  it("sends the address of the console with a new state and an S256 challenge", async () => {
    const body = await begun();

    expect(sent(0).url).toBe("/auth/human/start");
    expect(sent(0).init.headers).not.toHaveProperty("Authorization");
    expect(body.redirect_uri).toBe("https://console.example/review/");
    expect(body.state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(body.code_challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const pending = JSON.parse(sessionStorage.getItem("mr-person-login") ?? "{}") as Record<string, string>;
    expect(pending.state).toBe(body.state);
    expect(pending.verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(pending.verifier).not.toBe(body.code_challenge);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pending.verifier)));
    const challenge = btoa(String.fromCodePoint(...digest)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    expect(body.code_challenge).toBe(challenge);
  });

  it("returns the address of the identity provider", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(answer({ transaction_id: "t".repeat(43), authorization_url: "https://id.example/authorize?x=1" }));
    expect(await beginPersonLogin(PLACE)).toBe("https://id.example/authorize?x=1");
  });

  it.each(["http://id.example/authorize", "javascript:alert(1)", "not a url"])("refuses the sign-in address %s", async (url) => {
    vi.mocked(fetch).mockResolvedValueOnce(answer({ transaction_id: "t".repeat(43), authorization_url: url }));
    await expect(beginPersonLogin(PLACE)).rejects.toMatchObject({ code: "invalid_login" });
    expect(sessionStorage.getItem("mr-person-login")).toBeNull();
  });

  it("keeps the query and the fragment out of the address of the console", () => {
    expect(consoleAddress({ origin: "https://c.example", pathname: "/" })).toBe("https://c.example/");
  });
});

describe("completePersonLogin", () => {
  const history = { replaceState: vi.fn() };
  beforeEach(() => history.replaceState.mockReset());

  it("does nothing on a load that is not an answer of the identity provider", async () => {
    await begun();
    expect(await completePersonLogin(PLACE, sessionStorage, history)).toBeNull();
    expect(history.replaceState).not.toHaveBeenCalled();
    expect(sessionStorage.getItem("mr-person-login")).not.toBeNull();
  });

  it("does nothing for an answer that no login of this page waits for", async () => {
    const place = { ...PLACE, search: "?code=c&state=s" };
    expect(await completePersonLogin(place, sessionStorage, history)).toBeNull();
    sessionStorage.setItem("mr-person-login", "{not json");
    expect(await completePersonLogin(place, sessionStorage, history)).toBeNull();
    sessionStorage.setItem("mr-person-login", JSON.stringify({ state: 1 }));
    expect(await completePersonLogin(place, sessionStorage, history)).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("removes the code from the address, then exchanges it one time", async () => {
    const { state } = await begun();
    const pending = JSON.parse(sessionStorage.getItem("mr-person-login") ?? "{}") as Record<string, string>;
    vi.mocked(fetch).mockImplementationOnce(() => {
      expect(history.replaceState).toHaveBeenCalledWith(null, "", "/review/#top");
      expect(sessionStorage.getItem("mr-person-login")).toBeNull();
      return Promise.resolve(answer({ token: "mrh_token", token_type: "Bearer", principal_id: "human-alice", grants: [], expires_at: 1800000000 }));
    });

    const session = await completePersonLogin({ ...PLACE, search: `?code=the-code&state=${state}`, hash: "#top" }, sessionStorage, history);

    expect(session).toEqual({ kind: "person", token: "mrh_token", principalId: "human-alice", expiresAt: 1800000000000 });
    expect(sent(1).url).toBe("/auth/human/exchange");
    expect(sent(1).body).toEqual({ transaction_id: "t".repeat(43), code: "the-code", state, code_verifier: pending.verifier });
    expect(JSON.stringify(sessionStorage)).not.toContain("mrh_token");
    expect(localStorage).toHaveLength(0);
  });

  it.each([
    ["a different state", (state: string) => `?code=c&state=${state}x`],
    ["no code", (state: string) => `?state=${state}`],
    ["two codes", (state: string) => `?code=a&code=b&state=${state}`],
    ["two states", (state: string) => `?code=a&state=${state}&state=${state}`],
  ])("refuses an answer with %s", async (_name, search) => {
    const { state } = await begun();
    await expect(completePersonLogin({ ...PLACE, search: search(state ?? "") }, sessionStorage, history)).rejects.toMatchObject({ code: "invalid_login" });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(sessionStorage.getItem("mr-person-login")).toBeNull();
    expect(history.replaceState).toHaveBeenCalledWith(null, "", "/review/");
  });

  it("reports a refusal of the identity provider without its free text", async () => {
    await begun();
    const refused = completePersonLogin({ ...PLACE, search: "?error=access_denied&error_description=Click+here" }, sessionStorage, history);
    await expect(refused).rejects.toMatchObject({ code: "login_refused", message: "the identity provider did not complete the sign-in (access_denied)" });
    await begun();
    const odd = completePersonLogin({ ...PLACE, search: "?error=%3Cb%3Ebad%3C%2Fb%3E" }, sessionStorage, history);
    await expect(odd).rejects.toMatchObject({ message: "the identity provider did not complete the sign-in" });
  });
});

describe("signOutPerson", () => {
  it("ends the session at the router with the token of the page", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(answer({ signed_out: true }));
    await signOutPerson(SESSION);
    expect(sent(0).url).toBe("/auth/human/sign-out");
    expect(sent(0).init.headers).toMatchObject({ Authorization: "Bearer mrh_token" });
    expect(sent(0).init.body).toBeUndefined();
  });

  it("does not fail when the router is not reachable", async () => {
    vi.mocked(fetch).mockRejectedValueOnce(new Error("offline"));
    await expect(signOutPerson(SESSION)).resolves.toBeUndefined();
  });
});
