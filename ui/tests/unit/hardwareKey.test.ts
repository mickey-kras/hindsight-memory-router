import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  approveItem,
  approveMaskedItem,
  bulkReview,
  hasScope,
  postponeItem,
  previewMask,
  reconcileItem,
  reevaluateItem,
  rejectItem,
  runCleanup,
  sessionExpired,
  ApiError,
  type AdminTokens,
} from "../../src/lib/api";
import {
  base64urlToBytes,
  bytesToBase64url,
  confirmWithKey,
  creationOptions,
  enrollKey,
  HardwareKeyError,
  listKeys,
  fetchSessionExpiry,
  probeConsoleMode,
  removeKey,
  requestOptions,
  signInWithKey,
  type HardwareSession,
} from "../../src/lib/hardwareKey";
import { DecryptError } from "../../src/lib/quarantineCrypto";
import { decryptWithReviewAgentKeyId } from "../../src/lib/reviewAgent";
import type { DecryptedQuarantineObject, EncryptedQuarantineEnvelope } from "../../src/lib/types";

const QID = "q_test_0123456789abcdef";

const TOKEN = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
const REF = "c".repeat(64);
const SESSION: HardwareSession = {
  kind: "hardware",
  token: TOKEN,
  expiresAt: "2099-01-01T00:00:00Z",
  credential: REF,
  postponeStepUp: false,
};
const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "c" };
const CHALLENGE = bytesToBase64url(new Uint8Array([1, 2, 3, 4]));
const OPTIONS = {
  challenge_id: "challenge-1",
  public_key: {
    challenge: CHALLENGE,
    timeout: 60000,
    rpId: "localhost",
    allowCredentials: [{ id: bytesToBase64url(new Uint8Array([9, 9])), type: "public-key" }],
    userVerification: "required",
  },
};

class FakePublicKeyCredential {
  readonly type = "public-key";
  constructor(
    readonly id: string,
    readonly rawId: ArrayBuffer,
    readonly response: Record<string, unknown>,
  ) {}
}

function assertionCredential(): FakePublicKeyCredential {
  const bytes = (values: number[]) => new Uint8Array(values).buffer;
  return new FakePublicKeyCredential("AQI", bytes([1, 2]), {
    clientDataJSON: bytes([3]),
    authenticatorData: bytes([4]),
    signature: bytes([5]),
    userHandle: null,
  });
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

let get: ReturnType<typeof vi.fn>;
let create: ReturnType<typeof vi.fn>;
let fetchMock: ReturnType<typeof vi.fn>;

function bodies(): Array<Record<string, unknown>> {
  return fetchMock.mock.calls.map((call) => {
    const init = call[1] as RequestInit | undefined;
    return typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
  });
}

function urls(): string[] {
  return fetchMock.mock.calls.map((call) => String(call[0]));
}

beforeEach(() => {
  get = vi.fn().mockResolvedValue(assertionCredential());
  create = vi.fn();
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("PublicKeyCredential", FakePublicKeyCredential);
  vi.stubGlobal("navigator", { credentials: { get, create } });
});

afterEach(() => vi.unstubAllGlobals());

describe("base64url helpers", () => {
  it("round-trips bytes without padding", () => {
    const bytes = new Uint8Array([251, 255, 0, 62, 63]);
    const encoded = bytesToBase64url(bytes);
    expect(encoded).not.toMatch(/[+/=]/);
    expect([...base64urlToBytes(encoded)]).toEqual([...bytes]);
    expect(() => base64urlToBytes("not base64url!")).toThrow(HardwareKeyError);
  });

  it("decodes request and creation options and requires user verification", () => {
    const request = requestOptions({ ...OPTIONS.public_key, userVerification: "discouraged" });
    expect(request.userVerification).toBe("required");
    expect([...new Uint8Array(request.challenge as ArrayBuffer)]).toEqual([1, 2, 3, 4]);
    expect(request.allowCredentials?.[0]?.type).toBe("public-key");
    const creation = creationOptions({
      rp: { name: "Memory Router", id: "localhost" },
      user: { id: bytesToBase64url(new Uint8Array([7])), name: "console", displayName: "console" },
      challenge: CHALLENGE,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ id: "AQ", type: "public-key", transports: ["usb"] }],
      authenticatorSelection: { residentKey: "discouraged", userVerification: "preferred" },
    });
    expect(creation.authenticatorSelection).toEqual({ residentKey: "discouraged", userVerification: "required" });
    expect(creation.attestation).toBe("none");
    expect(creation.excludeCredentials?.[0]?.transports).toEqual(["usb"]);
    expect(creation.rp).toEqual({ name: "Memory Router", id: "localhost" });
    expect(() => creationOptions({ challenge: CHALLENGE })).toThrow(HardwareKeyError);
    const user = { id: "Bw", name: "console" };
    expect(() => creationOptions({ rp: { id: "localhost" }, user, challenge: CHALLENGE })).toThrow(
      "invalid relying party",
    );
    expect(creationOptions({ rp: { name: "Memory Router" }, user, challenge: CHALLENGE }).rp).toEqual({
      name: "Memory Router",
    });
    expect(() => requestOptions({})).toThrow("missing challenge");
  });
});

describe("console mode probe and sign-in", () => {
  it("reads the mode without a token and treats only a missing route as off", async () => {
    fetchMock.mockResolvedValueOnce(json({ hardware_key_mode: true, postpone_step_up: false }));
    expect(await probeConsoleMode()).toEqual({ hardwareKeyMode: true, postponeStepUp: false });
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(new Headers(init.headers).has("authorization")).toBe(false);
    fetchMock.mockResolvedValueOnce(json({ error: "not_found" }, 404));
    expect(await probeConsoleMode()).toBeNull();
    fetchMock.mockResolvedValueOnce(new Response("<html>", { status: 200 }));
    await expect(probeConsoleMode()).rejects.toThrow();
    fetchMock.mockResolvedValueOnce(json({ hardware_key_mode: "yes", postpone_step_up: false }));
    await expect(probeConsoleMode()).rejects.toThrow("the router gave no console mode");
    fetchMock.mockResolvedValueOnce(json({ error: "bad_gateway" }, 502));
    await expect(probeConsoleMode()).rejects.toMatchObject({ status: 502 });
    fetchMock.mockRejectedValueOnce(new TypeError("offline"));
    await expect(probeConsoleMode()).rejects.toMatchObject({ code: "network_error" });
  });

  it("reads the end time of the session and rejects a malformed response", async () => {
    fetchMock.mockResolvedValueOnce(json({ expires_at: "2099-01-01T00:15:00Z", credential: "c".repeat(64) }));
    expect(await fetchSessionExpiry(SESSION)).toBe("2099-01-01T00:15:00Z");
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/auth/console/session");
    expect(new Headers((fetchMock.mock.calls[0]?.[1] as RequestInit).headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    fetchMock.mockResolvedValueOnce(json({ expires_at: "soon" }));
    await expect(fetchSessionExpiry(SESSION)).rejects.toThrow("invalid router session response");
  });

  it("signs in with one assertion and keeps the postpone setting", async () => {
    fetchMock
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ token: TOKEN, expires_at: "2099-01-01T00:00:00Z", credential: REF }));
    const session = await signInWithKey({ hardwareKeyMode: true, postponeStepUp: true });
    expect(session).toEqual({ ...SESSION, postponeStepUp: true });
    expect(urls()).toEqual(["/auth/console/login/options", "/auth/console/login"]);
    expect(bodies()[1]).toMatchObject({
      challenge_id: "challenge-1",
      credential: { id: "AQI", rawId: "AQI", type: "public-key", response: { signature: "BQ" } },
    });
    expect(get).toHaveBeenCalledOnce();
  });

  it("rejects a malformed login response and a cancelled prompt", async () => {
    fetchMock.mockResolvedValueOnce(json(OPTIONS)).mockResolvedValueOnce(json({ token: "admin-token" }));
    await expect(signInWithKey({ hardwareKeyMode: true, postponeStepUp: false })).rejects.toThrow(
      "invalid router login response",
    );
    get.mockRejectedValueOnce(new DOMException("cancelled", "NotAllowedError"));
    fetchMock.mockResolvedValueOnce(json(OPTIONS));
    await expect(signInWithKey({ hardwareKeyMode: true, postponeStepUp: false })).rejects.toMatchObject({
      code: "hardware_key_cancelled",
    });
    get.mockResolvedValueOnce(null);
    fetchMock.mockResolvedValueOnce(json(OPTIONS));
    await expect(confirmWithKey(SESSION, { action: "cleanup", cleanup: {} })).rejects.toMatchObject({
      code: "hardware_key_failed",
    });
  });

  it("reports a browser without WebAuthn", async () => {
    vi.stubGlobal("navigator", {});
    await expect(signInWithKey({ hardwareKeyMode: true, postponeStepUp: false })).rejects.toMatchObject({
      code: "hardware_key_unsupported",
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("step-up on review actions", () => {
  function stepUpRound(result: unknown = { ok: true }) {
    fetchMock.mockResolvedValueOnce(json(OPTIONS)).mockResolvedValueOnce(json(result));
  }

  it("binds a reject to the item and its digest", async () => {
    stepUpRound();
    await rejectItem(SESSION, QID, "d".repeat(64));
    expect(urls()).toEqual([
      "/auth/console/step-up/options",
      "/admin/quarantine/items/q_test_0123456789abcdef/reject",
    ]);
    expect(bodies()[0]).toEqual({
      action: "reject",
      quarantine_id: QID,
      expected_sha256: "d".repeat(64),
    });
    expect(bodies()[1]).toMatchObject({ expected_sha256: "d".repeat(64), step_up: { challenge_id: "challenge-1" } });
    for (const call of fetchMock.mock.calls) {
      expect(new Headers((call[1] as RequestInit).headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    }
  });

  it("asks for postpone confirmation only when the router says so", async () => {
    fetchMock.mockResolvedValueOnce(json({ postponed: true }));
    await postponeItem(SESSION, QID, "d".repeat(64));
    expect(urls()).toEqual(["/admin/quarantine/items/q_test_0123456789abcdef/postpone"]);
    expect(bodies()[0]).toEqual({ expected_sha256: "d".repeat(64) });
    stepUpRound();
    await postponeItem({ ...SESSION, postponeStepUp: true }, QID, "d".repeat(64));
    expect(bodies()[1]).toMatchObject({ action: "postpone" });
    expect(get).toHaveBeenCalledOnce();
  });

  it("sends the recipient key id with a confirmed approval", async () => {
    const decrypted = { quarantine_id: QID } as DecryptedQuarantineObject;
    stepUpRound();
    await approveItem(SESSION, QID, decrypted, {
      expectedSha256: "d".repeat(64),
      keyId: "e".repeat(64),
    });
    expect(bodies()[1]).toMatchObject({ decrypted, key_id: "e".repeat(64), step_up: { challenge_id: "challenge-1" } });
    await expect(approveItem(SESSION, QID, decrypted)).rejects.toMatchObject({
      code: "hardware_key_step_up_required",
    });
  });

  it("confirms the masked text of the preview, and the preview needs no touch", async () => {
    const decrypted = { quarantine_id: QID } as DecryptedQuarantineObject;
    fetchMock.mockResolvedValueOnce(json({ would_pass: true }));
    await previewMask(SESSION, QID, decrypted);
    expect(bodies()[0]).toEqual({ decrypted });
    expect(get).not.toHaveBeenCalled();
    stepUpRound();
    await approveMaskedItem(SESSION, QID, decrypted, {
      expectedSha256: "d".repeat(64),
      maskedSha256: "f".repeat(64),
      keyId: "e".repeat(64),
    });
    expect(bodies()[1]).toEqual({
      action: "approve_masked",
      quarantine_id: QID,
      expected_sha256: "d".repeat(64),
      masked_sha256: "f".repeat(64),
    });
    expect(bodies()[2]).toMatchObject({
      decrypted,
      masked_sha256: "f".repeat(64),
      key_id: "e".repeat(64),
      step_up: { challenge_id: "challenge-1" },
    });
  });

  it("confirms a bulk action one time for the exact set of item versions", async () => {
    const decrypted = { quarantine_id: QID } as DecryptedQuarantineObject;
    const snapshot = { quarantine_id: QID, expected_sha256: "d".repeat(64), expected_updated_at: "2026-01-01T00:00:00Z" };
    stepUpRound({ bulk: true });
    await bulkReview(SESSION, "approve", [{ ...snapshot, decrypted, key_id: "e".repeat(64) }]);
    expect(urls()).toEqual(["/auth/console/step-up/options", "/admin/quarantine/bulk/approve"]);
    // The challenge request names the versions only; the plaintext goes with the action.
    expect(bodies()[0]).toEqual({ action: "bulk_approve", items: [snapshot] });
    expect(bodies()[1]).toEqual({
      items: [{ ...snapshot, decrypted, key_id: "e".repeat(64) }],
      step_up: { challenge_id: "challenge-1", credential: expect.any(Object) as unknown },
    });
    expect(get).toHaveBeenCalledOnce();
    fetchMock.mockResolvedValueOnce(json({ bulk: true }));
    await bulkReview(TOKENS, "reject", [snapshot]);
    expect(urls()[2]).toBe("/admin/quarantine/bulk/reject");
    expect(bodies()[2]).toEqual({ items: [snapshot] });
    expect(get).toHaveBeenCalledOnce();
  });

  it("confirms a bulk postpone only when the router asks for it", async () => {
    const snapshot = { quarantine_id: QID, expected_sha256: "d".repeat(64), expected_updated_at: "2026-01-01T00:00:00Z" };
    fetchMock.mockResolvedValueOnce(json({ bulk: true }));
    await bulkReview(SESSION, "postpone", [snapshot]);
    expect(urls()).toEqual(["/admin/quarantine/bulk/postpone"]);
    expect(bodies()[0]).toEqual({ items: [snapshot] });
    stepUpRound({ bulk: true });
    await bulkReview({ ...SESSION, postponeStepUp: true }, "postpone", [snapshot]);
    expect(urls().slice(1)).toEqual(["/auth/console/step-up/options", "/admin/quarantine/bulk/postpone"]);
    expect(bodies()[1]).toEqual({ action: "bulk_postpone", items: [snapshot] });
  });

  it("scans an item again without a confirmation", async () => {
    const decrypted = { quarantine_id: QID } as DecryptedQuarantineObject;
    fetchMock.mockResolvedValueOnce(json({ reevaluated: true, would_pass: true }));
    await expect(reevaluateItem(SESSION, QID, decrypted)).resolves.toMatchObject({ would_pass: true });
    expect(urls()).toEqual(["/admin/quarantine/items/q_test_0123456789abcdef/reevaluate"]);
    expect(bodies()[0]).toEqual({ decrypted });
    expect(get).not.toHaveBeenCalled();
  });

  it("keeps token requests unchanged", async () => {
    const decrypted = { quarantine_id: QID } as DecryptedQuarantineObject;
    fetchMock.mockResolvedValueOnce(json({ ok: true })).mockResolvedValueOnce(json({ ok: true }));
    await approveItem(TOKENS, QID, decrypted, { expectedSha256: "d".repeat(64), keyId: "e".repeat(64) });
    await runCleanup(TOKENS, { scope: "pending", dry_run: false, expected_count: 1 });
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit).body).toBe(JSON.stringify({ decrypted }));
    expect((fetchMock.mock.calls[1]?.[1] as RequestInit).body).toBe(
      JSON.stringify({ scope: "pending", dry_run: false, expected_count: 1 }),
    );
    expect(get).not.toHaveBeenCalled();
  });

  it("binds reconcile and cleanup to their exact selection", async () => {
    stepUpRound();
    await reconcileItem(SESSION, QID, {
      action: "confirmed_applied",
      decision: "approve",
      expected_sha256: "d".repeat(64),
      expected_updated_at: "2026-01-01T00:00:00Z",
    });
    expect(bodies()[0]).toEqual({
      action: "reconcile",
      quarantine_id: QID,
      expected_sha256: "d".repeat(64),
      reconcile_action: "confirmed_applied",
      decision: "approve",
    });
    fetchMock.mockResolvedValueOnce(json({ dry_run: true, count: 2, encrypted_bytes: 10 }));
    await runCleanup(SESSION, { scope: "all", dry_run: true });
    stepUpRound({ dry_run: false, count: 2, encrypted_bytes: 10 });
    await runCleanup(SESSION, { scope: "all", reasons: ["suspicious_content"], dry_run: false, expected_count: 2 });
    expect(bodies()[3]).toEqual({
      action: "cleanup",
      cleanup: { scope: "all", reasons: ["suspicious_content"], dry_run: false, expected_count: 2 },
    });
    expect(get).toHaveBeenCalledTimes(2);
  });
});

describe("session scope and expiry", () => {
  it("treats only the session-required error as an ended hardware session", () => {
    expect(hasScope(SESSION, "cleanup")).toBe(true);
    expect(hasScope({ ...TOKENS, cleanup: "" }, "cleanup")).toBe(false);
    const required = new ApiError(401, "hardware_key_session_required", "sign in");
    const assertion = new ApiError(401, "hardware_key_assertion_invalid", "bad");
    expect(sessionExpired(SESSION, required)).toBe(true);
    expect(sessionExpired(SESSION, assertion)).toBe(false);
    expect(sessionExpired("host", assertion)).toBe(true);
    expect(sessionExpired(TOKENS, required)).toBe(false);
    expect(sessionExpired(SESSION, new Error("x"))).toBe(false);
  });
});

describe("security key enrollment", () => {
  it("lists keys with the read token while the mode is off", async () => {
    fetchMock.mockResolvedValueOnce(json({ credentials: [], hardware_key_mode: false }));
    expect(await listKeys(TOKENS)).toEqual([]);
    expect(new Headers((fetchMock.mock.calls[0]?.[1] as RequestInit).headers).get("authorization")).toBe("Bearer r");
    await expect(listKeys("host")).rejects.toMatchObject({ code: "token_missing" });
    await expect(listKeys({ ...TOKENS, read: "" })).rejects.toMatchObject({ code: "token_missing" });
  });

  it("bootstraps enrollment with the review token and no step-up", async () => {
    const created = new FakePublicKeyCredential("Bw", new Uint8Array([7]).buffer, {
      clientDataJSON: new Uint8Array([1]).buffer,
      attestationObject: new Uint8Array([2]).buffer,
      getPublicKey: () => new Uint8Array([3]).buffer,
    });
    create.mockResolvedValueOnce(created);
    fetchMock
      .mockResolvedValueOnce(
        json({
          challenge_id: "register-1",
          public_key: {
            rp: { name: "Memory Router", id: "localhost" },
            user: { id: "AQ", name: "quarantine-console", displayName: "quarantine-console" },
            challenge: CHALLENGE,
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
      )
      .mockResolvedValueOnce(json({ credential: REF, label: "desk", created_at: "now", last_used_at: null }, 201));
    expect((await enrollKey(TOKENS, "desk")).label).toBe("desk");
    expect(bodies()[1]).toEqual({
      label: "desk",
      challenge_id: "register-1",
      credential: {
        id: "Bw",
        rawId: "Bw",
        type: "public-key",
        response: { clientDataJSON: "AQ", attestationObject: "Ag", publicKey: "Aw" },
        clientExtensionResults: {},
      },
    });
    expect(get).not.toHaveBeenCalled();
  });

  it("confirms enrollment and removal with an enrolled key while the mode is on", async () => {
    create.mockResolvedValueOnce(
      new FakePublicKeyCredential("Bw", new Uint8Array([7]).buffer, {
        clientDataJSON: new Uint8Array([1]).buffer,
        attestationObject: new Uint8Array([2]).buffer,
      }),
    );
    fetchMock
      .mockResolvedValueOnce(
        json({
          challenge_id: "register-1",
          public_key: { rp: { name: "x", id: "localhost" }, user: { id: "AQ", name: "c" }, challenge: CHALLENGE, pubKeyCredParams: [] },
        }),
      )
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ credential: REF, label: "desk", created_at: "now", last_used_at: null }, 201))
      .mockResolvedValueOnce(json(OPTIONS))
      .mockResolvedValueOnce(json({ removed: true }));
    await enrollKey(SESSION, "desk");
    await removeKey(SESSION, REF);
    expect(bodies()[1]).toEqual({ action: "enroll_key", credential_id: "Bw" });
    expect(bodies()[2]).toMatchObject({ step_up: { challenge_id: "challenge-1" } });
    expect(bodies()[3]).toEqual({ action: "remove_key", credential: REF });
    expect(urls()[4]).toBe(`/auth/console/credentials/${REF}/remove`);
    await expect(removeKey(SESSION, "../x")).rejects.toThrow("invalid key reference");
  });
});

describe("review agent key id", () => {
  const envelope = JSON.parse(
    readFileSync(new URL("../fixtures/q_provider_0123456789abcdef.envelope.json", import.meta.url), "utf8"),
  ) as EncryptedQuarantineEnvelope;
  const decrypted: DecryptedQuarantineObject = {
    quarantine_id: "q_provider_0123456789abcdef",
    created_at: "2026-09-16T18:25:46.000000+00:00",
    reason: "suspicious_content",
    payload: { action: "security_event" },
  };

  it("returns a valid key id and rejects a malformed one", async () => {
    fetchMock.mockResolvedValueOnce(json({ decrypted, key_id: "f".repeat(64) }));
    expect(await decryptWithReviewAgentKeyId(envelope, "s".repeat(32))).toEqual({ decrypted, keyId: "f".repeat(64) });
    fetchMock.mockResolvedValueOnce(json({ decrypted }));
    expect(await decryptWithReviewAgentKeyId(envelope, "s".repeat(32))).toEqual({ decrypted });
    fetchMock.mockResolvedValueOnce(json({ decrypted, key_id: "nope" }));
    await expect(decryptWithReviewAgentKeyId(envelope, "s".repeat(32))).rejects.toThrow(DecryptError);
  });
});

describe("hardware session storage", () => {
  it("keeps a valid session in sessionStorage and drops a lapsed one", async () => {
    const store = new Map<string, string>();
    vi.stubGlobal("sessionStorage", {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => store.set(key, value),
      removeItem: (key: string) => store.delete(key),
    });
    const { clearHardwareSession, loadHardwareSession, saveHardwareSession } = await import("../../src/lib/session");
    saveHardwareSession(SESSION);
    expect(loadHardwareSession()).toEqual(SESSION);
    saveHardwareSession({ ...SESSION, expiresAt: "2000-01-01T00:00:00Z" });
    expect(loadHardwareSession()).toBeNull();
    expect(store.has("mr-console-session")).toBe(false);
    store.set("mr-console-session", JSON.stringify({ kind: "hardware", token: TOKEN }));
    expect(loadHardwareSession()).toBeNull();
    store.set("mr-console-session", "{");
    expect(loadHardwareSession()).toBeNull();
    clearHardwareSession();
    expect(store.size).toBe(0);
  });
});
