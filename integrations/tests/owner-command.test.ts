import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { secureEntry } from "../src/coding-agents/human-session.js";
import { OWNER_USAGE, grantsFor, parseOwnerCommand, runOwnerCommand } from "../src/coding-agents/owner-command.js";

const keychain = vi.hoisted(() => ({ records: new Map<string, string>() }));
vi.mock("node:module", () => ({
  createRequire:
    () =>
    (name: string): unknown => {
      if (name !== "@napi-rs/keyring") throw new Error("unexpected native dependency");
      return {
        Entry: class {
          private readonly key: string;
          constructor(service: string, account: string) {
            this.key = `${service}:${account}`;
          }
          getPassword(): string | null {
            return keychain.records.get(this.key) ?? null;
          }
          setPassword(value: string): void {
            keychain.records.set(this.key, value);
          }
          deleteCredential(): boolean {
            return keychain.records.delete(this.key);
          }
        },
      };
    },
}));

const router = "https://router.example.test/prefix";
const token = `mrh_${"a".repeat(32)}_${"b".repeat(64)}`;
const renewed = `mrh_${"c".repeat(32)}_${"d".repeat(64)}`;
const refreshToken = `mrr_${"1".repeat(32)}_${"2".repeat(64)}`;
const code = `mre_${"e".repeat(32)}_${"f".repeat(64)}`;
const expiresAtMs = Date.UTC(2030, 0, 2, 3, 4, 5);
const overview = {
  owner: "human-alice",
  max_agents: 10,
  max_banks: 5,
  banks: [
    {
      bank: "human-alice:notes",
      scopes: ["bank.config.read", "bank.list", "memory.recall", "memory.retain"],
      owned: true,
      created_at_ms: 1,
    },
    { bank: "shared", scopes: ["bank.list", "memory.recall"], owned: false, created_at_ms: null },
    { bank: "config-only", scopes: ["bank.config.read"], owned: false, created_at_ms: null },
  ],
};
const agents = {
  items: [
    {
      principal_id: "human-alice:researcher",
      name: "researcher",
      state: "active",
      locked: false,
      grants: [{ bank: "human-alice:notes", scopes: ["bank.list", "memory.recall"] }],
    },
    { principal_id: "human-alice:builder", name: "builder", state: "suspended", locked: true, grants: [] },
  ],
};
const issuedCode = { principal_id: "human-alice:researcher", enrolment_code: code, expires_at_ms: expiresAtMs };

let directory: string;
interface Call {
  method: string;
  path: string;
  body: unknown;
  headers: Headers;
  redirect: RequestInit["redirect"];
}
type Answer = Response | (() => Response | Promise<Response>);

function routerMock(answers: Record<string, Answer> = {}): Call[] {
  const calls: Call[] = [];
  const defaults: Record<string, Answer> = {
    "GET /v1/owner": () => Response.json(overview),
    "GET /v1/owner/agents": () => Response.json(agents),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init: RequestInit = {}) => {
      const path = String(input).slice(router.length);
      const method = init.method ?? "GET";
      calls.push({
        method,
        path,
        body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
        headers: new Headers(init.headers),
        redirect: init.redirect,
      });
      const answer = { ...defaults, ...answers }[`${method} ${path}`];
      if (!answer) return Response.json({ error: "not_found", message: "not found" }, { status: 404 });
      return typeof answer === "function" ? answer() : answer;
    }),
  );
  return calls;
}

function provision(harnesses: Record<string, object> = { codex: { human: { credentialRef: "person" } } }): void {
  writeFileSync(
    join(directory, "router.json"),
    JSON.stringify({
      routerUrl: router,
      principals: Object.fromEntries(
        Object.entries(harnesses).map(([harness, credential]) => [
          harness,
          { ...credential, writeBank: "private", additionalReadBanks: [], mapPathToBank: { [directory]: "private" } },
        ]),
      ),
    }),
  );
}

function signIn(harness = "codex", overrides: Record<string, unknown> = {}): void {
  secureEntry(router, "person", harness).setPassword(
    JSON.stringify({
      token,
      principal_id: "human-alice",
      expires_at: Math.floor(Date.now() / 1000) + 3000,
      routerUrl: router,
      ...overrides,
    }),
  );
}

async function run(...argv: string[]): Promise<{ status: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const status = await runOwnerCommand(argv, { out: (line) => out.push(line), err: (line) => err.push(line) });
  return { status, out: out.join("\n"), err: err.join("\n") };
}

const failed = (error: string, status: number) => Response.json({ error, message: `SENSITIVE ${token}` }, { status });

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "owner-command-"));
  provision();
  vi.stubEnv("HOME", directory);
  vi.stubEnv("HINDSIGHT_ROUTER_CONFIG", join(directory, "router.json"));
  vi.stubEnv("HINDSIGHT_MCP_HARNESS", "");
  keychain.records.clear();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  rmSync(directory, { recursive: true, force: true });
});

describe("argument parsing", () => {
  it.each([
    [["agents", "list"], { action: "list", banks: [] }],
    [
      [
        "agents",
        "add",
        "researcher",
        "--bank",
        "notes",
        "--bank",
        "shared:x",
        "--scopes",
        "memory.recall,bank.list,memory.recall",
      ],
      {
        action: "add",
        name: "researcher",
        banks: [{ bank: "notes" }, { bank: "shared:x", scopes: ["memory.recall", "bank.list"] }],
      },
    ],
    [["agents", "code", "researcher"], { action: "code", name: "researcher", banks: [] }],
    [["agents", "suspend", "a.b_c-1"], { action: "suspend", name: "a.b_c-1", banks: [] }],
    [
      ["agents", "resume", "researcher", "--harness", "codex"],
      { action: "resume", name: "researcher", banks: [], harness: "codex" },
    ],
    [["agents", "revoke", "researcher"], { action: "revoke", name: "researcher", banks: [] }],
    [
      ["agents", "grants", "--bank", "notes", "researcher"],
      { action: "grants", name: "researcher", banks: [{ bank: "notes" }] },
    ],
    [["banks", "add", "notes"], { action: "bank", name: "notes", banks: [] }],
  ])("accepts %j", (argv, expected) => {
    expect(parseOwnerCommand(argv)).toEqual({ name: undefined, harness: undefined, ...expected });
  });

  it.each([
    [["agents", "unknown"]],
    [["banks", "list"]],
    [["agents", "list", "extra"]],
    [["agents", "list", "--bank", "notes"]],
    [["agents", "add", "researcher"]],
    [["agents", "add", "--bank", "notes"]],
    [["agents", "add", "researcher", "--bank"]],
    [["agents", "add", "researcher", "--scopes", "memory.recall", "--bank", "notes"]],
    [["agents", "add", "researcher", "--bank", "notes", "--scopes", "bank.list", "--scopes", "memory.recall"]],
    [["agents", "add", "researcher", "--bank", "notes", "--scopes"]],
    [["agents", "add", "researcher", "--bank", "notes", "--scopes", "--bank"]],
    [["agents", "list", "--scopes", "memory.recall"]],
    [["agents", "code", "researcher", "--scopes", "memory.recall"]],
    [["agents", "add", "researcher", "--bank", "--harness"]],
    [["agents", "add", "researcher", "second", "--bank", "notes"]],
    [["agents", "grants", "researcher"]],
    [["agents", "code", "researcher", "--bank", "notes"]],
    [["agents", "code"]],
    [["agents", "revoke", "researcher", "--api-token=secret"]],
    [["agents", "revoke", "researcher", "-x"]],
    [["agents", "list", "--harness", "codex", "--harness", "claude-code"]],
    [["banks", "add"]],
    [["banks", "add", "notes", "--bank", "notes"]],
  ])("rejects %j with the usage", async (argv) => {
    const calls = routerMock();
    signIn();
    expect(() => parseOwnerCommand(argv)).toThrow(OWNER_USAGE);
    const result = await run(...argv);
    expect(result).toEqual({ status: 1, out: "", err: OWNER_USAGE });
    expect(result.err).not.toContain("secret");
    expect(calls).toHaveLength(0);
  });

  it.each(["Researcher", "-agent", ".agent", "a/b", "a:b", "a".repeat(49), "agent name"])(
    "rejects the name %j before a request",
    async (name) => {
      const calls = routerMock();
      signIn();
      const results = await Promise.all([run("agents", "revoke", name), run("banks", "add", name)]);
      for (const result of results) {
        expect(result.status).toBe(1);
        expect(result.err).toMatch(/name must match|^usage:/);
      }
      expect(calls).toHaveLength(0);
    },
  );

  it.each(["agents", "banks"])("shows the usage for %s without an action", async (group) => {
    expect(await run(group)).toEqual({ status: 0, out: OWNER_USAGE, err: "" });
  });
});

describe("grants from --bank values", () => {
  const parsed = {
    owner: overview.owner,
    maxAgents: 10,
    maxBanks: 5,
    banks: overview.banks.map(({ bank, scopes, owned }) => ({ bank, scopes, owned })),
  };

  it("gives the read and write scopes that the router reports when a bank has no scopes", () => {
    expect(grantsFor([{ bank: "human-alice:notes" }, { bank: "shared" }], parsed)).toEqual([
      { bank: "human-alice:notes", scopes: ["bank.list", "memory.recall", "memory.retain"] },
      { bank: "shared", scopes: ["bank.list", "memory.recall"] },
    ]);
  });

  it("accepts a short name for an own bank and gives exactly the scopes of --scopes", () => {
    expect(grantsFor([{ bank: "notes" }], parsed)).toEqual([
      { bank: "human-alice:notes", scopes: ["bank.list", "memory.recall", "memory.retain"] },
    ]);
    expect(
      grantsFor(
        [
          { bank: "notes", scopes: ["memory.recall"] },
          { bank: "shared", scopes: ["bank.list"] },
        ],
        parsed,
      ),
    ).toEqual([
      { bank: "human-alice:notes", scopes: ["memory.recall"] },
      { bank: "shared", scopes: ["bank.list"] },
    ]);
  });

  it("never splits a bank value at a colon", () => {
    const both = {
      ...parsed,
      banks: [...parsed.banks, { bank: "shared:memory.recall", scopes: ["bank.list", "memory.retain"], owned: false }],
    };
    expect(grantsFor([{ bank: "shared", scopes: ["memory.recall"] }], both)).toEqual([
      { bank: "shared", scopes: ["memory.recall"] },
    ]);
    expect(grantsFor([{ bank: "shared:memory.recall" }], both)).toEqual([
      { bank: "shared:memory.recall", scopes: ["bank.list", "memory.retain"] },
    ]);
    expect(() => grantsFor([{ bank: "shared:memory.recall" }], parsed)).toThrow("does not name one of your banks");
    expect(() => grantsFor([{ bank: "notes:memory.recall" }], parsed)).toThrow("does not name one of your banks");
  });

  it("refuses a short name that is also the ID of a different bank", () => {
    const both = { ...parsed, banks: [...parsed.banks, { bank: "notes", scopes: ["memory.recall"], owned: false }] };
    expect(() => grantsFor([{ bank: "notes" }], both)).toThrow("matches two of your banks");
    expect(() => grantsFor([{ bank: "notes", scopes: ["memory.recall"] }], both)).toThrow("matches two of your banks");
    expect(grantsFor([{ bank: "human-alice:notes", scopes: ["bank.list"] }, { bank: "=notes" }], both)).toEqual([
      { bank: "human-alice:notes", scopes: ["bank.list"] },
      { bank: "notes", scopes: ["memory.recall"] },
    ]);
    expect(() => grantsFor([{ bank: "=shared-x" }], both)).toThrow("does not name one of your banks");
  });

  it.each([
    [[{ bank: "unknown" }], "does not name one of your banks"],
    [[{ bank: "unknown", scopes: ["memory.recall"] }], "does not name one of your banks"],
    [[{ bank: "" }], "does not name one of your banks"],
    [[{ bank: "config-only" }], "cannot give read or write scopes for this bank"],
    [[{ bank: "notes" }, { bank: "human-alice:notes", scopes: ["bank.list"] }], "Give each bank one time"],
  ])("rejects %j", (requests, message) => {
    expect(() => grantsFor(requests, parsed)).toThrow(message);
  });

  it.each(["", "memory.recall,,bank.list", "MEMORY", "memory.recall,", "memory recall"])(
    "rejects the --scopes value %j before a request",
    async (scopes) => {
      const calls = routerMock();
      signIn();
      const result = await run("agents", "add", "researcher", "--bank", "notes", "--scopes", scopes);
      expect(result).toEqual({
        status: 1,
        out: "",
        err: "The value of --scopes is not valid. Use --scopes scope,scope.",
      });
      expect(calls).toHaveLength(0);
    },
  );
});

describe("owner requests", () => {
  beforeEach(() => signIn());

  it("lists the agents and the banks with only the session of the person", async () => {
    const calls = routerMock();
    const result = await run("agents", "list");
    expect(result.status).toBe(0);
    expect(result.err).toBe("");
    expect(result.out.split("\n")).toEqual([
      "Owner: human-alice",
      "Agents (maximum 10):",
      "  researcher  active  grants: human-alice:notes [bank.list, memory.recall]",
      "  builder  suspended (locked by an admin)  grants: none",
      "Banks (maximum 5 of your own):",
      "  human-alice:notes  yours  scopes: bank.config.read, bank.list, memory.recall, memory.retain",
      "  shared  granted  scopes: bank.list, memory.recall",
      "  config-only  granted  scopes: bank.config.read",
    ]);
    expect(calls.map(({ method, path }) => `${method} ${path}`).sort()).toEqual([
      "GET /v1/owner",
      "GET /v1/owner/agents",
    ]);
    for (const call of calls) {
      expect(call.headers.get("Authorization")).toBe(`Bearer ${token}`);
      expect([...call.headers.keys()].sort()).toEqual(["accept", "authorization"]);
      expect(call.body).toBeUndefined();
      expect(call.redirect).toBe("error");
    }
  });

  it("lists an owner without agents and banks", async () => {
    routerMock({
      "GET /v1/owner": Response.json({ ...overview, banks: [] }),
      "GET /v1/owner/agents": Response.json({ items: [] }),
    });
    const result = await run("agents", "list");
    expect(result.out.split("\n")).toEqual([
      "Owner: human-alice",
      "Agents (maximum 10):",
      "  none",
      "Banks (maximum 5 of your own):",
      "  none",
    ]);
  });

  it("adds an agent and prints the code, its end and the next step", async () => {
    const calls = routerMock({ "POST /v1/owner/agents": Response.json(issuedCode) });
    const result = await run(
      "agents",
      "add",
      "researcher",
      "--bank",
      "notes",
      "--bank",
      "shared",
      "--scopes",
      "bank.list",
    );
    expect(result.status).toBe(0);
    expect(result.out.split("\n")).toEqual([
      "Agent human-alice:researcher: one-time enrolment code, valid until 2030-01-02T03:04:05.000Z:",
      code,
      `On the agent host, run: memory-router-enrol --router ${router} --token-file <path>`,
      "Give the code on standard input. A new code replaces each earlier code and key of the agent.",
    ]);
    expect(calls.map(({ method, path }) => `${method} ${path}`)).toEqual(["GET /v1/owner", "POST /v1/owner/agents"]);
    expect(calls[1].body).toEqual({
      name: "researcher",
      grants: [
        { bank: "human-alice:notes", scopes: ["bank.list", "memory.recall", "memory.retain"] },
        { bank: "shared", scopes: ["bank.list"] },
      ],
    });
    expect(calls[1].headers.get("Authorization")).toBe(`Bearer ${token}`);
    expect(calls[1].headers.get("Content-Type")).toBe("application/json");
  });

  it("sends no create request when a bank is not one of the banks of the person", async () => {
    const calls = routerMock();
    const result = await run("agents", "add", "researcher", "--bank", "private");
    expect(result).toMatchObject({ status: 1, out: "" });
    expect(result.err).toContain("does not name one of your banks");
    expect(calls.map(({ method }) => method)).toEqual(["GET"]);
  });

  it.each([
    ["code", issuedCode, code],
    ["suspend", { principal_id: "human-alice:researcher", state: "suspended" }, "is suspended."],
    ["resume", { principal_id: "human-alice:researcher", state: "active" }, "is active."],
    ["revoke", { principal_id: "human-alice:researcher", state: "revoked" }, "is revoked."],
  ])("sends agents %s as one POST without a body", async (action, answer, text) => {
    const calls = routerMock({ [`POST /v1/owner/agents/researcher/${action}`]: Response.json(answer) });
    const result = await run("agents", action, "researcher");
    expect(result.status).toBe(0);
    expect(result.out).toContain(text);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ method: "POST", path: `/v1/owner/agents/researcher/${action}`, body: undefined });
    expect(calls[0].headers.get("Authorization")).toBe(`Bearer ${token}`);
    expect(calls[0].headers.has("Content-Type")).toBe(false);
  });

  it("replaces the grants of an agent", async () => {
    const grants = [{ bank: "shared", scopes: ["bank.list", "memory.recall"] }];
    const calls = routerMock({
      "PUT /v1/owner/agents/researcher/grants": Response.json({ principal_id: "human-alice:researcher", grants }),
    });
    const result = await run("agents", "grants", "researcher", "--bank", "shared");
    expect(result).toEqual({
      status: 0,
      out: "Agent human-alice:researcher grants: shared [bank.list, memory.recall]",
      err: "",
    });
    expect(calls[1]).toMatchObject({ method: "PUT", path: "/v1/owner/agents/researcher/grants", body: { grants } });
    expect(calls[1].headers.get("Authorization")).toBe(`Bearer ${token}`);
  });

  it("adds a bank", async () => {
    const calls = routerMock({ "POST /v1/owner/banks": Response.json({ bank: "human-alice:notes" }, { status: 201 }) });
    const result = await run("banks", "add", "notes");
    expect(result).toEqual({
      status: 0,
      out: "Bank human-alice:notes is ready. Give it to an agent with --bank human-alice:notes.",
      err: "",
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ method: "POST", path: "/v1/owner/banks", body: { name: "notes" } });
    expect(calls[0].headers.get("Authorization")).toBe(`Bearer ${token}`);
  });

  it("removes control characters from router text", async () => {
    routerMock({ "POST /v1/owner/banks": Response.json({ bank: "bank\u001b[2J\u0007" }) });
    expect((await run("banks", "add", "notes")).out).toContain("Bank bank?[2J? is ready.");
  });
});

describe("the enrolment code", () => {
  beforeEach(() => signIn());

  it("goes only to standard output, never to the error sink, the console or the process streams", async () => {
    routerMock({ "POST /v1/owner/agents": Response.json(issuedCode) });
    const sinks = [
      vi.spyOn(process.stderr, "write").mockReturnValue(true),
      vi.spyOn(process.stdout, "write").mockReturnValue(true),
      vi.spyOn(console, "log").mockReturnValue(undefined),
      vi.spyOn(console, "error").mockReturnValue(undefined),
      vi.spyOn(console, "warn").mockReturnValue(undefined),
    ];
    const out = vi.fn();
    const err = vi.fn();
    expect(await runOwnerCommand(["agents", "add", "researcher", "--bank", "notes"], { out, err })).toBe(0);
    expect(out.mock.calls.flat().filter((line) => String(line).includes(code))).toEqual([code]);
    expect(err).not.toHaveBeenCalled();
    for (const sink of sinks) expect(sink).not.toHaveBeenCalled();
  });

  it("stays out of the error message when printing fails after the router gave the code", async () => {
    routerMock({ "POST /v1/owner/agents/researcher/code": Response.json(issuedCode) });
    const err = vi.fn();
    const out = vi.fn(() => {
      throw new Error(`terminal closed ${code}`);
    });
    expect(await runOwnerCommand(["agents", "code", "researcher"], { out, err })).toBe(1);
    expect(err.mock.calls).toEqual([["The command failed."]]);
  });

  it.each([
    [{ ...issuedCode, enrolment_code: "mre_short" }],
    [{ ...issuedCode, enrolment_code: undefined }],
    [[issuedCode]],
  ])("rejects an unknown code answer %# without printing it", async (answer) => {
    routerMock({ "POST /v1/owner/agents/researcher/code": Response.json(answer) });
    const result = await run("agents", "code", "researcher");
    expect(result).toEqual({ status: 1, out: "", err: "The router gave an answer that this command does not know." });
  });

  it("prints the code when the router gives no usable end time", async () => {
    routerMock({ "POST /v1/owner/agents/researcher/code": Response.json({ ...issuedCode, expires_at_ms: "soon" }) });
    const result = await run("agents", "code", "researcher");
    expect(result.status).toBe(0);
    expect(result.out).toContain(`valid until a time that the router did not give:\n${code}`);
  });
});

describe("router errors", () => {
  beforeEach(() => signIn());

  it.each([
    [403, "grant_not_allowed", "You cannot give this bank or one of these scopes"],
    [409, "principal_locked", "An admin suspended this agent"],
    [409, "principal_exists", "An agent with this name exists"],
    [409, "principal_not_active", "The agent is suspended or revoked"],
    [409, "principal_state_conflict", "The present state of the agent does not allow this action"],
    [429, "owner_quota", "You have the maximum number of agents or banks"],
    [400, "invalid_request", "The router refused the request as not valid"],
    [404, "not_found", "Owners are off on this router, or you are not signed in as a person"],
    [401, "unauthorized", "hindsight-coding-agents login"],
    [429, "principal_rate_limited", "The router limits your requests"],
    [503, "principal_rate_unavailable", "The router refused the request (HTTP 503)."],
  ])("maps %i %s to a fixed message", async (status, error, message) => {
    routerMock({ "POST /v1/owner/agents": failed(error, status) });
    const result = await run("agents", "add", "researcher", "--bank", "notes");
    expect(result.status).toBe(1);
    expect(result.out).toBe("");
    expect(result.err).toContain(message);
    expect(result.err).not.toContain("SENSITIVE");
    expect(result.err).not.toContain("mrh_");
  });

  it("maps 409 bank_exists", async () => {
    routerMock({ "POST /v1/owner/banks": failed("bank_exists", 409) });
    expect((await run("banks", "add", "notes")).err).toBe("A bank with this name exists. Use a different name.");
  });

  it("names the agent as a possible cause of a 404 on an agent action", async () => {
    routerMock();
    const result = await run("agents", "suspend", "missing");
    expect(result.err).toBe("The router has no agent of yours with this name, or owners are off on this router.");
  });

  it("reports owners off when the list gets 404", async () => {
    routerMock({ "GET /v1/owner": failed("not_found", 404), "GET /v1/owner/agents": failed("not_found", 404) });
    const result = await run("agents", "list");
    expect(result).toEqual({
      status: 1,
      out: "",
      err: "Owners are off on this router, or you are not signed in as a person.",
    });
  });

  it.each([
    ["a text body", () => new Response(`<html>${token}</html>`, { status: 502 }), "(HTTP 502)"],
    ["an empty body", () => new Response(null, { status: 500 }), "(HTTP 500)"],
    ["an unknown code", () => failed(`SENSITIVE ${token}`, 409), "(HTTP 409)"],
    ["a success that is not an object", () => Response.json([overview]), "does not know"],
    ["a success without an owner", () => Response.json({ banks: [] }), "does not know"],
    ["banks that are not a list", () => Response.json({ owner: "human-alice", banks: {} }), "does not know"],
    ["a bank without an ID", () => Response.json({ owner: "human-alice", banks: [{ scopes: [] }] }), "does not know"],
    ["a body above the limit", () => new Response("x".repeat(1_048_577)), "does not know"],
  ])("gives a fixed message for %s", async (_, answer, message) => {
    routerMock({ "GET /v1/owner": answer });
    const result = await run("agents", "list");
    expect(result.status).toBe(1);
    expect(result.err).toContain(message);
    expect(result.err).not.toContain("mrh_");
    expect(result.err).not.toContain("SENSITIVE");
  });

  it("reports a router that does not answer without the URL or the token", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError(`fetch failed ${router} ${token}`);
      }),
    );
    expect(await run("agents", "list")).toEqual({ status: 1, out: "", err: "The router did not answer. Try again." });
  });
});

describe("the session of the person", () => {
  it.each([
    ["no stored session", () => undefined],
    ["an expired session without a refresh token", () => signIn("codex", { expires_at: 1 })],
    ["a malformed session", () => secureEntry(router, "person", "codex").setPassword("SENSITIVE")],
    ["a principal with an application token", () => provision({ codex: { tokenEnv: "ROUTER_TOKEN", principal: "x" } })],
    ["no configuration", () => vi.stubEnv("HINDSIGHT_ROUTER_CONFIG", join(directory, "missing.json"))],
    [
      "two human harnesses and no selection",
      () =>
        provision({
          codex: { human: { credentialRef: "person" } },
          "claude-code": { human: { credentialRef: "person" } },
        }),
    ],
  ])("says how to sign in with %s and sends nothing", async (_, arrange) => {
    arrange();
    const calls = routerMock();
    const result = await run("agents", "list");
    expect(result.status).toBe(1);
    expect(result.out).toBe("");
    expect(result.err).toContain("Run `hindsight-coding-agents login <harness>`");
    expect(result.err).not.toContain("SENSITIVE");
    expect(calls).toHaveLength(0);
  });

  it("uses the session of the selected harness", async () => {
    provision({ codex: { human: { credentialRef: "person" } }, "claude-code": { human: { credentialRef: "person" } } });
    signIn("claude-code", { token: renewed });
    const calls = routerMock();
    expect((await run("agents", "list", "--harness", "claude-code")).status).toBe(0);
    expect(calls[0].headers.get("Authorization")).toBe(`Bearer ${renewed}`);
    vi.stubEnv("HINDSIGHT_MCP_HARNESS", "claude-code");
    expect((await run("agents", "list")).status).toBe(0);
    expect((await run("agents", "list", "--harness", "codex")).status).toBe(1);
  });

  it("renews an expired session before the request, as each memory request does", async () => {
    signIn("codex", { expires_at: Math.floor(Date.now() / 1000) - 10, refresh_token: refreshToken });
    const calls = routerMock({
      "POST /auth/human/refresh": () =>
        Response.json({
          token: renewed,
          token_type: "Bearer",
          refresh_token: `mrr_${"3".repeat(32)}_${"4".repeat(64)}`,
          principal_id: "human-alice",
          grants: [],
          expires_at: Math.floor(Date.now() / 1000) + 3600,
        }),
    });
    expect((await run("agents", "list")).status).toBe(0);
    expect(calls[0]).toMatchObject({ path: "/auth/human/refresh", body: { refresh_token: refreshToken } });
    expect(calls[0].headers.has("Authorization")).toBe(false);
    expect(calls.slice(1).map((call) => call.headers.get("Authorization"))).toEqual([
      `Bearer ${renewed}`,
      `Bearer ${renewed}`,
    ]);
  });

  it("reports a temporary failure when the router cannot renew the session now", async () => {
    signIn("codex", { expires_at: Math.floor(Date.now() / 1000) - 10, refresh_token: refreshToken });
    const calls = routerMock({ "POST /auth/human/refresh": () => new Response(null, { status: 503 }) });
    expect(await run("agents", "list")).toEqual({
      status: 1,
      out: "",
      err: "The router did not renew the session. Try again.",
    });
    expect(calls).toHaveLength(1);
  });
});
