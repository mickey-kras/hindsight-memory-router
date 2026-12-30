import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  bulkIntakeDocuments,
  editIntakeDocument,
  fetchIntakeDocument,
  fetchIntakePage,
  changePrincipal,
  createPrincipal,
  listConnectors,
  listPrincipals,
  listIntakeDocuments,
  revokeAllConnectors,
  revokeConnector,
  listIntakeSources,
  reviewIntakeDocument,
  syncIntakeSource,
  uploadIntakeFile,
  createIntakeInvite,
  type AdminTokens,
} from "../../src/lib/api";
import { bytesToBase64url, type HardwareSession } from "../../src/lib/hardwareKey";
import {
  approvable,
  bookState,
  bookStatusText,
  canRename,
  coverIndex,
  intakeDocumentPath,
  intakeNotConfigured,
  intakeSourceSyncPath,
  matchesSearch,
  NO_SHELF,
  savedPercent,
  shelfChips,
  shelfKeyName,
  shelvesOf,
  syncCountsSummary,
  syncOutcomeLabel,
  syncOutcomeTone,
} from "../../src/lib/intake";
import { INTAKE_STATUSES, type IntakeDocument } from "../../src/lib/types";

const SHA = "e".repeat(64);
const DOCUMENT_ID = `upload:books:${SHA}`;
const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "c" };
const SESSION: HardwareSession = {
  kind: "hardware",
  token: `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`,
  expiresAt: "2099-01-01T00:00:00Z",
  credential: "c".repeat(64),
  postponeStepUp: false,
};

class FakePublicKeyCredential {
  readonly type = "public-key";
  constructor(
    readonly id: string,
    readonly rawId: ArrayBuffer,
    readonly response: Record<string, unknown>,
  ) {}
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

let fetchMock: ReturnType<typeof vi.fn>;

function calls(): Array<{ url: string; body: Record<string, unknown> | null; authorization: string | null }> {
  return fetchMock.mock.calls.map((call) => {
    const init = call[1] as RequestInit | undefined;
    return {
      url: String(call[0]),
      body: typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null,
      authorization: new Headers(init?.headers).get("authorization"),
    };
  });
}

beforeEach(() => {
  fetchMock = vi.fn();
  const bytes = (values: number[]) => new Uint8Array(values).buffer;
  const get = vi.fn().mockResolvedValue(
    new FakePublicKeyCredential("AQI", bytes([1, 2]), {
      clientDataJSON: bytes([3]),
      authenticatorData: bytes([4]),
      signature: bytes([5]),
      userHandle: null,
    }),
  );
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("PublicKeyCredential", FakePublicKeyCredential);
  vi.stubGlobal("navigator", { credentials: { get, create: vi.fn() } });
});

afterEach(() => vi.unstubAllGlobals());

const BOOK: IntakeDocument = {
  document_id: DOCUMENT_ID,
  source_id: "books",
  contributor: "c",
  file_sha256: SHA,
  format: "pdf",
  title: "Game Design",
  author: "Ann Writer",
  shelf: "game-dev",
  size: 1,
  edition_of: null,
  supersedes: null,
  status: "pending_review",
  received_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  chunks: 1,
  error: null,
  findings: [],
  blocking: false,
};
const FINDING = { rule: "r", category: "c", detector: null, blocking: false, chunk: 0 };
const RETAIN = { total: 8, sent: 8, completed: 3, failed: 0, done: false, retained_at: null };

describe("intake rules", () => {
  it("puts each status on a tab and says what it means", () => {
    const table = Object.fromEntries(INTAKE_STATUSES.map((status) => [status, [bookState({ status }), bookStatusText({ ...BOOK, status })]]));
    expect(table).toEqual({
      received: ["working", "Reading the file"],
      converting: ["working", "Reading the file"],
      pending_review: ["review", "Waiting for your OK"],
      approved: ["working", "Waiting to save"],
      publishing: ["working", "Saving, 0%"],
      published: ["ready", "Saved"],
      failed: ["problem", "Needs a fix"],
      rejected: ["other", "Rejected"],
      removed: ["other", "Older version"],
      stopping: ["other", "Older version"],
      removing: ["other", "Older version"],
      superseded: ["other", "Older version"],
    });
    expect(bookStatusText({ ...BOOK, findings: [FINDING] })).toBe("Check 1 finding");
    expect(bookStatusText({ ...BOOK, findings: [FINDING, FINDING] })).toBe("Check 2 findings");
  });

  it("counts a document as saved only after Hindsight finished each part", () => {
    const published = { ...BOOK, status: "published" as const };
    expect(bookState({ ...published, retain: RETAIN })).toBe("working");
    expect(bookStatusText({ ...published, retain: RETAIN })).toBe("Saving, 37%");
    expect(bookState({ ...published, retain: { ...RETAIN, completed: 8, done: true } })).toBe("ready");
    const broken = { ...published, retain: { ...RETAIN, completed: 8, failed: 1, done: true } };
    expect(bookState(broken)).toBe("problem");
    expect(bookStatusText(broken)).toBe("Some parts were not saved");
    expect(savedPercent({ status: "published", retain: { ...RETAIN, total: 0 } })).toBeNull();
    expect(savedPercent({ status: "failed", retain: RETAIN })).toBeNull();
  });

  it("limits a bulk approval to documents without findings, and an edit to idle documents", () => {
    expect(approvable(BOOK)).toBe(true);
    expect(approvable({ ...BOOK, findings: [FINDING] })).toBe(false);
    expect(approvable({ ...BOOK, status: "failed" })).toBe(false);
    expect(canRename(BOOK)).toBe(true);
    expect(canRename({ status: "publishing" })).toBe(false);
  });

  it("makes a chip for each shelf, each source without shelves, and documents without a shelf", () => {
    const shelves = { books: ["technology", "game-dev"], documents: [] };
    const paper = { ...BOOK, source_id: "documents", shelf: null };
    expect(shelfChips([BOOK, paper], shelves)).toEqual(["shelf:technology", "shelf:game-dev", "source:documents"]);
    expect(shelfChips([{ ...BOOK, shelf: null }], shelves)).toContain(NO_SHELF);
    expect(["shelf:game-dev", "source:documents", NO_SHELF].map(shelfKeyName)).toEqual(["Game dev", "Private documents", "No shelf"]);
    expect(shelvesOf(shelves, "constructor")).toEqual([]);
  });

  it("searches the title and the author for each word", () => {
    expect(matchesSearch(BOOK, "")).toBe(true);
    expect(matchesSearch(BOOK, "WRITER  game")).toBe(true);
    expect(matchesSearch({ title: "Game", author: null }, "writer")).toBe(false);
  });

  it("keeps the cover colour of a document", () => {
    expect(coverIndex(DOCUMENT_ID, 6)).toBe(coverIndex(DOCUMENT_ID, 6));
    expect(coverIndex(DOCUMENT_ID, 6)).toBeLessThan(6);
  });

  it("keeps the colons of a document ID and encodes every other reserved character", () => {
    const encoded = DOCUMENT_ID.replaceAll(":", "%3A");
    expect(intakeDocumentPath(DOCUMENT_ID)).toBe(`/admin/intake/documents/${encoded}`);
    expect(intakeDocumentPath(DOCUMENT_ID, "approve")).toBe(`/admin/intake/documents/${encoded}/approve`);
    expect(intakeDocumentPath("a/../b?c#d e")).toBe("/admin/intake/documents/a%2F..%2Fb%3Fc%23d%20e");
  });
});

describe("pull source rules", () => {
  it("labels and colours each outcome, and a source that never ran", () => {
    const table = (["ok", "partial", "failed", null] as const).map((outcome) => [syncOutcomeLabel(outcome), syncOutcomeTone(outcome)]);
    expect(table).toEqual([
      ["ok", "ok"],
      ["partial", "warn"],
      ["failed", "danger"],
      ["never run", "neutral"],
    ]);
  });

  it("summarises the counts of the last run", () => {
    expect(syncCountsSummary({ listed: 9, added: 3, updated: 1, unchanged: 5, removed: 0, failed: 2 })).toBe(
      "3 added, 1 updated, 0 removed, 2 failed",
    );
    expect(syncCountsSummary(null)).toBeNull();
  });

  it("encodes the source ID segment of the sync path", () => {
    expect(intakeSourceSyncPath("docs-site")).toBe("/admin/intake/sources/docs-site/sync");
    expect(intakeSourceSyncPath("a/../b?c")).toBe("/admin/intake/sources/a%2F..%2Fb%3Fc/sync");
  });

  it("tells a router without intake from other errors", () => {
    expect(intakeNotConfigured(new ApiError(404, "admin_endpoint_not_found", "x"))).toBe(true);
    expect(intakeNotConfigured(new ApiError(404, "intake_source_not_found", "x"))).toBe(false);
    expect(intakeNotConfigured(new Error("x"))).toBe(false);
  });
});

describe("intake API", () => {
  it("lists with the read token and an optional status", async () => {
    fetchMock.mockResolvedValueOnce(json({ items: [], total: 0 })).mockResolvedValueOnce(json({ items: [], total: 0 }));
    await listIntakeDocuments(TOKENS, "pending_review");
    await listIntakeDocuments(TOKENS);
    expect(calls()).toEqual([
      { url: "/admin/intake/documents?status=pending_review", body: null, authorization: "Bearer r" },
      { url: "/admin/intake/documents", body: null, authorization: "Bearer r" },
    ]);
  });

  it("loads the documents after the limit of one response", async () => {
    const part = (ids: string[], total: number) => json({ items: ids.map((document_id) => ({ document_id })), total });
    // A new document moves "b" to the second response.
    fetchMock.mockResolvedValueOnce(part(["a", "b"], 3)).mockResolvedValueOnce(part(["b", "c"], 4));
    const { items, total } = await listIntakeDocuments(TOKENS);
    expect(items.map((item) => item.document_id)).toEqual(["a", "b", "c"]);
    expect(total).toBe(4);
    expect(calls().map(({ url }) => url)).toEqual(["/admin/intake/documents", "/admin/intake/documents?offset=2"]);
  });

  it("opens one document by its path", async () => {
    fetchMock.mockResolvedValueOnce(json({ document_id: DOCUMENT_ID }));
    await fetchIntakeDocument(TOKENS, DOCUMENT_ID);
    expect(calls()[0]?.url).toBe(`/admin/intake/documents/${encodeURIComponent(DOCUMENT_ID)}`);
  });

  it("sends only the digest with the review token in token mode", async () => {
    fetchMock.mockResolvedValueOnce(json({ document_id: DOCUMENT_ID, status: "rejected" }));
    const result = await reviewIntakeDocument(TOKENS, DOCUMENT_ID, "reject", SHA);
    expect(result.status).toBe("rejected");
    expect(calls()).toEqual([
      { url: `/admin/intake/documents/${encodeURIComponent(DOCUMENT_ID)}/reject`, body: { expected_sha256: SHA }, authorization: "Bearer rv" },
    ]);
  });

  it("binds the step-up to the intake action, the document, and the digest", async () => {
    const options = {
      challenge_id: "challenge-1",
      public_key: { challenge: bytesToBase64url(new Uint8Array([1, 2, 3])), rpId: "localhost", allowCredentials: [] },
    };
    fetchMock.mockResolvedValueOnce(json(options)).mockResolvedValueOnce(json({ document_id: DOCUMENT_ID, status: "approved" }));
    await reviewIntakeDocument(SESSION, DOCUMENT_ID, "approve", SHA);
    const [stepUp, action] = calls();
    expect(stepUp).toEqual({
      url: "/auth/console/step-up/options",
      body: { action: "intake_approve", document_id: DOCUMENT_ID, expected_sha256: SHA },
      authorization: `Bearer ${SESSION.token}`,
    });
    expect(action?.url).toBe(`/admin/intake/documents/${encodeURIComponent(DOCUMENT_ID)}/approve`);
    expect(action?.body).toMatchObject({ expected_sha256: SHA, step_up: { challenge_id: "challenge-1" } });
  });

  it("confirms a set of documents with one step-up", async () => {
    const options = { challenge_id: "challenge-9", public_key: { challenge: "AQID", rpId: "localhost", allowCredentials: [] } };
    const items = [{ document_id: DOCUMENT_ID, expected_sha256: SHA }];
    fetchMock.mockResolvedValueOnce(json(options)).mockResolvedValueOnce(json({ results: [] })).mockResolvedValueOnce(json({ results: [] }));
    await bulkIntakeDocuments(SESSION, "remove", items);
    await bulkIntakeDocuments(TOKENS, "approve", items);
    const [stepUp, removed, approved] = calls();
    expect(stepUp?.body).toEqual({ action: "intake_bulk_remove", items });
    expect(removed?.url).toBe("/admin/intake/bulk/remove");
    expect(removed?.body).toMatchObject({ items, step_up: { challenge_id: "challenge-9" } });
    expect(approved).toEqual({ url: "/admin/intake/bulk/approve", body: { items }, authorization: "Bearer rv" });
  });

  it("gets one page, and edits without a step-up", async () => {
    fetchMock.mockResolvedValueOnce(json({ page: 2, text: "x" })).mockResolvedValueOnce(json({ shelf: null }));
    await fetchIntakePage(TOKENS, DOCUMENT_ID, 2);
    await editIntakeDocument(SESSION, DOCUMENT_ID, { shelf: null });
    const path = `/admin/intake/documents/${encodeURIComponent(DOCUMENT_ID)}`;
    expect(calls()).toEqual([
      { url: `${path}/pages/2`, body: null, authorization: "Bearer r" },
      { url: `${path}/edit`, body: { shelf: null }, authorization: `Bearer ${SESSION.token}` },
    ]);
  });

  it("lists the pull sources with the read token", async () => {
    fetchMock.mockResolvedValueOnce(json({ items: [] }));
    expect(await listIntakeSources(TOKENS)).toEqual({ items: [] });
    expect(calls()).toEqual([{ url: "/admin/intake/sources", body: null, authorization: "Bearer r" }]);
  });

  it("syncs a source with the review token and an empty body", async () => {
    fetchMock.mockResolvedValueOnce(json({ source_id: "docs-site", status: "scheduled" }, 202));
    expect(await syncIntakeSource(TOKENS, "docs-site")).toEqual({ source_id: "docs-site", status: "scheduled" });
    expect(calls()).toEqual([{ url: "/admin/intake/sources/docs-site/sync", body: {}, authorization: "Bearer rv" }]);
  });

  it("syncs with the console session alone in hardware-key mode", async () => {
    fetchMock.mockResolvedValueOnce(json({ source_id: "docs-site", status: "scheduled" }, 202));
    await syncIntakeSource(SESSION, "docs-site");
    expect(calls()).toEqual([
      { url: "/admin/intake/sources/docs-site/sync", body: {}, authorization: `Bearer ${SESSION.token}` },
    ]);
  });
});

describe("operator upload and invite api", () => {
  const OPTIONS = {
    challenge_id: "challenge-3",
    public_key: { challenge: bytesToBase64url(new Uint8Array([1])), rpId: "localhost", allowCredentials: [] },
  };
  const ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

  function uploadHeader(index: number): Record<string, unknown> {
    const init = fetchMock.mock.calls[index]?.[1] as RequestInit;
    const headers = new Headers(init.headers);
    expect(headers.get("content-type")).toBe("application/octet-stream");
    const raw = (headers.get("x-intake-upload") ?? "").replaceAll("-", "+").replaceAll("_", "/");
    const bytes = Uint8Array.from(atob(raw), (char) => char.codePointAt(0) ?? 0);
    return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
  }

  it("sends the file as the body and the fields in a header", async () => {
    fetchMock.mockResolvedValueOnce(json({ document_id: "upload:books:x", status: "received" }, 202));
    const file = new File(["abc"], "Žlutý.txt");
    const result = await uploadIntakeFile(TOKENS, "books", file, { title: "T" });
    expect(result.status).toBe("received");
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/admin/intake/sources/books/uploads");
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(new TextDecoder().decode(init.body as ArrayBuffer)).toBe("abc");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer rv");
    expect(uploadHeader(0)).toEqual({ filename: "Žlutý.txt", sha256: ABC, title: "T" });
  });

  it("confirms the source and the digest with the key in hardware-key mode", async () => {
    fetchMock
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ document_id: "upload:books:x", status: "received" }, 202));
    await uploadIntakeFile(SESSION, "books", new File(["abc"], "a.txt"));
    expect(calls()[0]).toEqual({
      url: "/auth/console/step-up/options",
      body: { action: "intake_upload", source_id: "books", expected_sha256: ABC },
      authorization: `Bearer ${SESSION.token}`,
    });
    const header = uploadHeader(1);
    expect(header.sha256).toBe(ABC);
    expect((header.step_up as Record<string, unknown>).challenge_id).toBe("challenge-3");
  });

  it("names the replaced document in the body and in the confirmation", async () => {
    const done = { document_id: "upload:books:x", status: "approved" };
    fetchMock.mockResolvedValueOnce(json(done)).mockResolvedValueOnce(json(OPTIONS)).mockResolvedValueOnce(json(done));
    await reviewIntakeDocument(TOKENS, "upload:books:x", "approve", ABC, "upload:books:y");
    await reviewIntakeDocument(SESSION, "upload:books:x", "approve", ABC, "upload:books:y");
    const sent = calls();
    expect(sent[0]?.body).toEqual({ expected_sha256: ABC, replaces: "upload:books:y" });
    expect(sent[1]?.body).toEqual({
      action: "intake_approve",
      document_id: "upload:books:x",
      expected_sha256: ABC,
      replaces: "upload:books:y",
    });
    expect(sent[2]?.body).toMatchObject({ expected_sha256: ABC, replaces: "upload:books:y" });
  });

  it("makes an invite, with a confirmation of the name and the sources in hardware-key mode", async () => {
    const invite = { invite_id: "ab", invite: "mri1.x", expires_at: "2026-12-02T00:00:00Z" };
    fetchMock.mockResolvedValueOnce(json(invite, 201)).mockResolvedValueOnce(json(OPTIONS)).mockResolvedValueOnce(json(invite, 201));
    expect(await createIntakeInvite(TOKENS, "Carol", ["books"])).toEqual(invite);
    await createIntakeInvite(SESSION, "Carol", ["books"]);
    const sent = calls();
    expect(sent[0]).toEqual({
      url: "/admin/intake/invites",
      body: { display_name: "Carol", sources: ["books"] },
      authorization: "Bearer rv",
    });
    expect(sent[1]?.body).toEqual({ action: "intake_contributor_invite", display_name: "Carol", sources: ["books"] });
    expect(sent[2]?.body).toMatchObject({ display_name: "Carol", sources: ["books"] });
    expect((sent[2]?.body?.step_up as Record<string, unknown>).challenge_id).toBe("challenge-3");
  });
});

// The connector calls share the admin transport and the step-up helper with the intake calls.
describe("connector api", () => {
  const FAMILY = "F".repeat(22);
  const OPTIONS = {
    challenge_id: "challenge-2",
    public_key: { challenge: bytesToBase64url(new Uint8Array([1])), rpId: "localhost", allowCredentials: [] },
  };

  it("lists with the read token and revokes with the review token in token mode", async () => {
    fetchMock.mockResolvedValueOnce(json({ items: [] })).mockResolvedValueOnce(json({ family_id: FAMILY, status: "revoked" }));
    expect(await listConnectors(TOKENS)).toEqual({ items: [] });
    await revokeConnector(TOKENS, FAMILY);
    expect(calls()).toEqual([
      { url: "/admin/connectors", body: null, authorization: "Bearer r" },
      { url: `/admin/connectors/families/${FAMILY}/revoke`, body: {}, authorization: "Bearer rv" },
    ]);
  });

  it("binds the step-up to the family or to the kill switch", async () => {
    fetchMock
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ family_id: FAMILY, status: "revoked" }))
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ revoked: 3 }));
    await revokeConnector(SESSION, FAMILY);
    expect(await revokeAllConnectors(SESSION)).toEqual({ revoked: 3 });
    const [one, revoked, all, killed] = calls();
    expect(one?.body).toEqual({ action: "connector_revoke", family_id: FAMILY });
    expect(revoked?.body).toMatchObject({ step_up: { challenge_id: "challenge-2" } });
    expect(all?.body).toEqual({ action: "connector_revoke_all" });
    expect(killed?.url).toBe("/admin/connectors/revoke-all");
  });

  it("refuses a family id that is not one", async () => {
    await expect(revokeConnector(TOKENS, "../x")).rejects.toMatchObject({ code: "invalid_family_id" });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// The agent calls bind each change to the agent, and a new agent also to its role (#1246).
describe("agent api", () => {
  const OPTIONS = {
    challenge_id: "challenge-4",
    public_key: { challenge: bytesToBase64url(new Uint8Array([1])), rpId: "localhost", allowCredentials: [] },
  };
  const CODE = { principal_id: "agent-one", enrolment_code: "mre_x", expires_at_ms: 1 };

  it("lists the agents with the read token", async () => {
    fetchMock.mockResolvedValueOnce(json({ items: [], roles: ["reader"] }));
    expect(await listPrincipals(TOKENS)).toEqual({ items: [], roles: ["reader"] });
    expect(calls()).toEqual([{ url: "/admin/principals", body: null, authorization: "Bearer r" }]);
  });

  it("binds the step-up to the agent and to the role of a new agent", async () => {
    fetchMock
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json(CODE))
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ principal_id: "agent-one", state: "revoked" }));
    expect(await createPrincipal(SESSION, "agent-one", "reader")).toEqual(CODE);
    expect(await changePrincipal(SESSION, "agent-one", "revoke")).toEqual({ principal_id: "agent-one", state: "revoked" });
    const [one, created, two, revoked] = calls();
    expect(one?.body).toEqual({ action: "principal_create", principal_id: "agent-one", role: "reader" });
    expect(created?.url).toBe("/admin/principals");
    expect(created?.body).toMatchObject({ principal_id: "agent-one", role: "reader", step_up: { challenge_id: "challenge-4" } });
    expect(two?.body).toEqual({ action: "principal_revoke", principal_id: "agent-one" });
    expect(revoked?.url).toBe("/admin/principals/agent-one/revoke");
  });

  it("refuses an agent id that is not one", async () => {
    await expect(changePrincipal(TOKENS, "../x", "code")).rejects.toMatchObject({ code: "invalid_principal_id" });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
