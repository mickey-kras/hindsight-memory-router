import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineKind,
} from "../../src/lib/types";

vi.mock("../../src/lib/api", () => ({
  approveItem: vi.fn(),
  rejectItem: vi.fn(),
  postponeItem: vi.fn(),
  reconcileItem: vi.fn(),
}));
vi.mock("../../src/lib/reviewAgent", () => ({ decryptWithReviewAgentKeyId: vi.fn() }));
vi.mock("../../src/lib/quarantineCrypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/quarantineCrypto")>()),
  decryptEnvelope: vi.fn(),
  pqShareOf: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { decryptWithReviewAgentKeyId: decryptWithReviewAgent } = await import("../../src/lib/reviewAgent");
const { DecryptError, decryptEnvelope, pqShareOf } = await import("../../src/lib/quarantineCrypto");
const logic = await import("../../src/components/itemDetailLogic");

const TOKENS = { read: "r", review: "rv", cleanup: "c" };

function summary(
  kind: QuarantineKind,
  overrides: Partial<QuarantineItemSummary> = {},
): QuarantineItemSummary {
  return {
    quarantine_id: "q_1",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-02T00:00:00Z",
    kind,
    reason: "suspicious_content",
    sha256: "summary-hash",
    status: "pending",
    postpone_count: 0,
    requarantine_count: 0,
    ...overrides,
  };
}

function decryptedWith(payload: unknown): DecryptedQuarantineObject {
  return {
    quarantine_id: "q_1",
    created_at: "2026-01-01T00:00:00Z",
    reason: "suspicious_content",
    payload,
  };
}

function detailWith(provider?: string): QuarantineItemResponse {
  return {
    record: summary("retain_request", { sha256: "record-hash", updated_at: "2026-01-03T00:00:00Z" }),
    encrypted: { encryption: provider === undefined ? {} : { provider } },
  } as unknown as QuarantineItemResponse;
}

beforeEach(() => vi.clearAllMocks());

describe("executeAction", () => {
  const plaintext = decryptedWith({});

  it("refuses approval before decryption", async () => {
    const onAction = vi.fn();
    await expect(
      logic.executeAction("approve", {
        tokens: TOKENS, item: summary("retain_request"), decrypted: null, onAction,
      }),
    ).rejects.toThrow("decrypt the item before approving");
    expect(api.approveItem).not.toHaveBeenCalled();
    expect(onAction).not.toHaveBeenCalled();
  });

  it.each([
    ["retain_request", {}, "approved q_1"],
    ["blocked_content", { exception_active: true }, "approved exact exception q_1; applies to matching later calls"],
    ["blocked_content", {}, "classified q_1 as false positive; content remains blocked"],
  ] as const)("approves %s with the decrypted object", async (kind, result, message) => {
    vi.mocked(api.approveItem).mockResolvedValue(result);
    const onAction = vi.fn();
    await logic.executeAction("approve", {
      tokens: TOKENS, item: summary(kind), decrypted: plaintext, onAction,
    });
    expect(api.approveItem).toHaveBeenCalledWith(TOKENS, "q_1", plaintext);
    expect(onAction).toHaveBeenCalledWith(message);
  });

  it.each([
    ["retain_request", "rejected q_1"],
    ["blocked_content", "classified q_1 as true positive; content remains blocked"],
  ] as const)("rejects %s", async (kind, message) => {
    const onAction = vi.fn();
    await logic.executeAction("reject", {
      tokens: TOKENS, item: summary(kind), decrypted: null, onAction,
    });
    expect(api.rejectItem).toHaveBeenCalledWith(TOKENS, "q_1", "summary-hash");
    expect(onAction).toHaveBeenCalledWith(message);
  });

  it("postpones", async () => {
    const onAction = vi.fn();
    await logic.executeAction("postpone", {
      tokens: "host", item: detailWith().record, decrypted: null, onAction,
    });
    expect(api.postponeItem).toHaveBeenCalledWith("host", "q_1", "record-hash");
    expect(onAction).toHaveBeenCalledWith("postponed q_1");
  });

  it.each([
    ["retain_request", { decision: "approve" }],
    ["recalled_memory", { decision: "reject" }],
    ["blocked_content", {}],
  ] as const)("reconciles %s against the displayed record", async (kind, decision) => {
    const onAction = vi.fn();
    await logic.executeAction("confirmed_applied", {
      tokens: TOKENS, item: { ...detailWith().record, kind }, decrypted: null, onAction,
    });
    expect(api.reconcileItem).toHaveBeenCalledWith(TOKENS, "q_1", {
      action: "confirmed_applied",
      ...decision,
      expected_sha256: "record-hash",
      expected_updated_at: "2026-01-03T00:00:00Z",
    });
    expect(onAction).toHaveBeenCalledWith("reconciled q_1 (confirmed_applied)");
  });

  it("reconciles against the summary when no detail has loaded", async () => {
    await logic.executeAction("confirmed_not_applied", {
      tokens: TOKENS, item: summary("retain_request"), decrypted: null, onAction: vi.fn(),
    });
    expect(api.reconcileItem).toHaveBeenCalledWith(TOKENS, "q_1", expect.objectContaining({
      expected_sha256: "summary-hash",
      expected_updated_at: "2026-01-02T00:00:00Z",
    }));
  });
});

describe("decryptItem", () => {
  const key = {} as CryptoKey;
  const plaintext = decryptedWith({});

  it("uses the review agent for provider-backed envelopes", async () => {
    vi.mocked(decryptWithReviewAgent).mockResolvedValue({ decrypted: plaintext });
    const detail = detailWith("pkcs11");
    await expect(logic.decryptItem(detail, {
      useAgent: false, agentCredential: "cred", tokens: "host", localKey: null,
    })).resolves.toBe(plaintext);
    expect(decryptWithReviewAgent).toHaveBeenCalledWith(detail.encrypted, "cred");
    expect(decryptEnvelope).not.toHaveBeenCalled();
  });

  it("uses the review agent when the reviewer opts in", async () => {
    vi.mocked(decryptWithReviewAgent).mockResolvedValue({ decrypted: plaintext });
    await logic.decryptItem(detailWith(), {
      useAgent: true, agentCredential: "cred", tokens: TOKENS, localKey: key,
    });
    expect(decryptWithReviewAgent).toHaveBeenCalled();
    expect(decryptEnvelope).not.toHaveBeenCalled();
  });

  it("requires a review token before calling the agent", async () => {
    await expect(logic.decryptItem(detailWith("pkcs11"), {
      useAgent: false, agentCredential: "cred", tokens: { ...TOKENS, review: "" }, localKey: null,
    })).rejects.toBeInstanceOf(DecryptError);
    expect(decryptWithReviewAgent).not.toHaveBeenCalled();
  });

  it("decrypts locally with an imported key", async () => {
    vi.mocked(decryptEnvelope).mockResolvedValue(plaintext);
    const detail = detailWith();
    await expect(logic.decryptItem(detail, {
      useAgent: false, agentCredential: "", tokens: TOKENS, localKey: key, localKeyId: "kid",
    })).resolves.toBe(plaintext);
    expect(decryptEnvelope).toHaveBeenCalledWith(detail.encrypted, key, "kid");
  });

  it("returns null without a local key", async () => {
    await expect(logic.decryptItem(detailWith(), {
      useAgent: false, agentCredential: "", tokens: TOKENS, localKey: null,
    })).resolves.toBeNull();
    expect(decryptEnvelope).not.toHaveBeenCalled();
  });
});

describe("payload extraction", () => {
  it.each([
    [null, null],
    [decryptedWith("text"), null],
    [decryptedWith(null), null],
    [decryptedWith({}), null],
    [decryptedWith({ ordered_payload_json: 2 }), null],
    [decryptedWith({ ordered_payload_json: "{}" }), "{}"],
  ])("extracts the ordered payload from %j", (decrypted, ordered) => {
    expect(logic.extractOrderedPayload(decrypted)).toBe(ordered);
  });
});

describe("labels and prompts", () => {
  it.each([
    [true, "retain_request", "Finalize approval", "Finalize rejection"],
    [false, "blocked_content", "Report false positive", "Confirm block"],
    [false, "recalled_memory", "Keep memory", "Invalidate memory"],
    [false, "retain_request", "Approve into memory", "Reject"],
    [false, "security_event", "Approve into memory", "Dismiss"],
    [false, "recall_request", "Approve into memory", "Dismiss"],
  ] as const)("labels finalize=%s kind=%s", (canFinalize, kind, approve, reject) => {
    expect(logic.approveLabel(canFinalize, kind)).toBe(approve);
    expect(logic.rejectLabel(canFinalize, kind)).toBe(reject);
  });

  it.each(["retain_request", "recalled_memory", "blocked_content", "recall_request", "security_event"] as const)(
    "explains %s",
    (kind) => {
      expect(logic.kindExplanation(kind).length).toBeGreaterThan(20);
    },
  );

  it("explains why approval is disabled", () => {
    expect(logic.approveTitle(false, true)).toBe("decrypt first");
    expect(logic.approveTitle(true, false)).toBe("review token required");
    expect(logic.approveTitle(true, true)).toBe("");
    expect(logic.reviewTokenTitle(false)).toBe("review token required");
    expect(logic.reviewTokenTitle(true)).toBe("");
    expect(logic.actionHint(true, false, true)).toBe("Decrypt the item to enable approval.");
    expect(logic.actionHint(false, false, true)).toBeNull();
    expect(logic.actionHint(true, true, false)).toBe("Actions need a review token.");
  });

  it.each([
    ["approve", "blocked_content", "Report this exact finding as a false positive?"],
    ["approve", "recalled_memory", "Keep this memory?"],
    ["approve", "retain_request", "Approve into memory?"],
    ["reject", "blocked_content", "Confirm the block?"],
    ["reject", "recalled_memory", "Invalidate this memory in Hindsight?"],
    ["reject", "retain_request", "Reject this write?"],
    ["reject", "security_event", "Dismiss this record?"],
    ["confirmed_applied", "retain_request", "Confirm the side effect reached Hindsight?"],
    ["confirmed_not_applied", "retain_request", "Confirm the side effect never reached Hindsight?"],
  ] as const)("prompts for %s (%s)", (action, kind, prompt) => {
    expect(logic.confirmPrompt(action, kind)).toContain(prompt);
  });

  it.each([
    ["approve", "Confirm"],
    ["reject", "Confirm"],
    ["confirmed_applied", "Confirm reconcile"],
    ["confirmed_not_applied", "Confirm reconcile"],
  ] as const)("labels the %s confirmation", (action, label) => {
    expect(logic.confirmLabel(false, action)).toBe(label);
    expect(logic.confirmLabel(true, action)).toBe("working...");
  });
});

describe("decryptMethod", () => {
  const off = { hardwareKeyMode: false, keyLoaded: false };
  const multi = (...keyIds: string[]): QuarantineItemResponse => {
    const detail = detailWith();
    return {
      ...detail,
      encrypted: {
        ...detail.encrypted,
        encryption: { ...detail.encrypted.encryption, wrapped_keys: keyIds.map((key_id) => ({ key_id, wrapped_key_b64: "AA==" })) },
      },
    };
  };

  it("uses the review agent for a provider envelope and in hardware-key mode", () => {
    expect(logic.decryptMethod(detailWith("pkcs11"), { ...off, keyLoaded: true })).toBe("agent");
    expect(logic.decryptMethod(detailWith(), { hardwareKeyMode: true, keyLoaded: true, localKeyId: "a" })).toBe("agent");
  });

  it("offers both methods when no key is in the tab", () => {
    expect(logic.decryptMethod(detailWith(), off)).toBe("either");
  });

  it("uses the imported key when it can open the envelope", () => {
    expect(logic.decryptMethod(detailWith(), { ...off, keyLoaded: true })).toBe("local");
    expect(logic.decryptMethod(multi("a", "b"), { ...off, keyLoaded: true, localKeyId: "b" })).toBe("local");
  });

  it("asks a security key in hardware-key mode when the item has its decrypt key", () => {
    const key = (key_id: string) => ({ credential: key_id, credential_id: key_id, key_id, encrypted_private_key: "", created_at: "", algorithm: "RSA-OAEP-SHA256" as const });
    const on = { hardwareKeyMode: true, keyLoaded: false, securityKeys: [key("p"), key("q")] };
    const fresh = multi("a", "b", "p");
    const old = multi("a", "b");
    expect(logic.itemSecurityKeys(fresh, on.securityKeys).map((entry) => entry.key_id)).toEqual(["p"]);
    expect(logic.decryptMethod(fresh, on)).toBe("key");
    expect(logic.securityKeyHint(fresh, on)).toBeNull();
    expect(logic.decryptMethod(fresh, { ...on, keyLoaded: true, localKeyId: "p" })).toBe("local");
    // The other security key is unlocked: this item needs the first one.
    expect(logic.decryptMethod(fresh, { ...on, keyLoaded: true, localKeyId: "q" })).toBe("key");
    expect(logic.securityKeyHint(fresh, { ...on, keyLoaded: true, localKeyId: "q" })).toBe(
      "Not encrypted for the unlocked security key. Use another security key.",
    );
    expect(logic.decryptMethod(old, on)).toBe("agent");
    expect(logic.securityKeyHint(old, on)).toBe("Quarantined before security-key decryption was enabled. Use the review agent.");
    // No hint without decrypt keys, outside hardware-key mode, or for a provider envelope.
    expect(logic.securityKeyHint(old, { ...on, securityKeys: [] })).toBeNull();
    expect(logic.securityKeyHint(old, { ...on, hardwareKeyMode: false })).toBeNull();
    expect(logic.securityKeyHint(detailWith("pkcs11"), on)).toBeNull();
  });

  it("selects the method of a version 3 item", () => {
    const pq = (keyWrap: string): QuarantineItemResponse =>
      ({ ...detailWith(), encrypted: { version: 3, encryption: { key_wrap: keyWrap, wrapped_keys: [{ key_id: "r" }], pq_wrapped_keys: [{ key_id: "p" }] } } }) as unknown as QuarantineItemResponse;
    const key = (key_id: string) => ({ credential: key_id, credential_id: key_id, key_id, encrypted_private_key: "", created_at: "", algorithm: "ML-KEM-768" as const });
    const on = { hardwareKeyMode: true, keyLoaded: false, securityKeys: [key("p"), key("r")] };
    const unlocked = { ...on, keyLoaded: true, pqUnlocked: true, localKeyId: "p" };
    const hybrid = pq("RSA-OAEP-SHA256+ML-KEM-768");
    const pqOnly = pq("ML-KEM-768");
    // Only the ML-KEM recipients count: an RSA decrypt key does not open a version 3 item.
    expect(logic.itemSecurityKeys(hybrid, on.securityKeys).map((entry) => entry.key_id)).toEqual(["p"]);
    expect(logic.decryptMethod(hybrid, on)).toBe("key");
    expect(logic.securityKeyHint(hybrid, on)).toContain("then use the review agent");
    expect(logic.securityKeyHint(pqOnly, on)).toBe("Touch an enrolled security key to decrypt it.");
    expect(logic.decryptMethod(hybrid, unlocked)).toBe("agent");
    expect(logic.securityKeyHint(hybrid, unlocked)).toContain("The review agent opens the share of the token");
    expect(logic.decryptMethod(pqOnly, unlocked)).toBe("local");
    expect(logic.securityKeyHint(pqOnly, unlocked)).toBeNull();
    // An RSA key in the tab, or the ML-KEM key of another security key.
    for (const other of [{ ...on, keyLoaded: true, localKeyId: "r" }, { ...unlocked, localKeyId: "q" }]) {
      expect(logic.decryptMethod(pqOnly, other)).toBe("key");
      expect(logic.securityKeyHint(pqOnly, other)).toContain("cannot open this item");
    }
    expect(logic.decryptMethod(pqOnly, { ...on, securityKeys: [] })).toBe("agent");
    expect(logic.securityKeyHint(pqOnly, { ...on, securityKeys: [] })).toBe("No enrolled security key can open this item.");
  });

  it("decrypts a version 3 item with the ML-KEM key, and the review agent for the hybrid key wrap", async () => {
    const pq = (keyWrap: string): QuarantineItemResponse =>
      ({ ...detailWith(), encrypted: { version: 3, encryption: { key_wrap: keyWrap } } }) as unknown as QuarantineItemResponse;
    const plaintext = decryptedWith({});
    const pqKey = { secretKey: new Uint8Array(1), keyId: "p" };
    const options = { useAgent: false, agentCredential: "cred", tokens: TOKENS, localKey: null };
    await expect(logic.decryptItemWithKeyId(pq("ML-KEM-768"), options)).rejects.toThrow("touch a security key first");

    vi.mocked(decryptEnvelope).mockResolvedValue(plaintext);
    const pqOnly = pq("ML-KEM-768");
    await expect(logic.decryptItemWithKeyId(pqOnly, { ...options, pqKey })).resolves.toEqual({ decrypted: plaintext, keyId: "p" });
    expect(decryptEnvelope).toHaveBeenCalledWith(pqOnly.encrypted, null, undefined, pqKey);
    expect(decryptWithReviewAgent).not.toHaveBeenCalled();

    const share = new Uint8Array(32);
    vi.mocked(pqShareOf).mockResolvedValue(share);
    vi.mocked(decryptWithReviewAgent).mockResolvedValue({ decrypted: plaintext, keyId: "r" });
    const hybrid = pq("RSA-OAEP-SHA256+ML-KEM-768");
    await expect(logic.decryptItemWithKeyId(hybrid, { ...options, pqKey })).resolves.toEqual({ decrypted: plaintext, keyId: "r" });
    expect(decryptWithReviewAgent).toHaveBeenCalledWith(hybrid.encrypted, "cred", share);
    await expect(logic.decryptItemWithKeyId(hybrid, { ...options, pqKey, tokens: { ...TOKENS, review: "" } })).rejects.toThrow("review token required");
  });

  it("uses the review agent when the imported key is not a recipient", () => {
    expect(logic.decryptMethod(multi("a", "b"), { ...off, keyLoaded: true, localKeyId: "c" })).toBe("agent");
  });
});
