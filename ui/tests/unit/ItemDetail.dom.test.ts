// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ImportedKey } from "../../src/components/ItemDetail";
import type {
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineKind,
  QuarantineStatus,
} from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  fetchItem: vi.fn(),
  approveItem: vi.fn(),
  rejectItem: vi.fn(),
  postponeItem: vi.fn(),
  reconcileItem: vi.fn(),
  reevaluateItem: vi.fn(),
}));
vi.mock("../../src/lib/reviewAgent", () => ({ decryptWithReviewAgentKeyId: vi.fn() }));
vi.mock("../../src/lib/prfDecrypt", () => ({ unlockDecryptKey: vi.fn() }));
vi.mock("../../src/lib/quarantineCrypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/quarantineCrypto")>()),
  importDecryptionKeyPem: vi.fn(),
  recipientKeyIdFromPem: vi.fn(),
  decryptEnvelope: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { decryptWithReviewAgentKeyId: decryptWithReviewAgent } = await import("../../src/lib/reviewAgent");
const crypto = await import("../../src/lib/quarantineCrypto");
const prfDecrypt = await import("../../src/lib/prfDecrypt");
const { HardwareKeyError } = await import("../../src/lib/hardwareKey");
const { ActionBar, ConfirmBar, ItemDetail } = await import("../../src/components/ItemDetail");

const KEY = {} as CryptoKey;
const KEY_ID = "a".repeat(64);
const PLAINTEXT = {
  quarantine_id: "q_1",
  created_at: "2026-01-01T00:00:00Z",
  reason: "suspicious_content",
  payload: { text: "secret" },
} as DecryptedQuarantineObject;

function summary(kind: QuarantineKind, status: QuarantineStatus = "pending"): QuarantineItemSummary {
  return {
    quarantine_id: "q_1",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind,
    reason: "suspicious_content",
    sha256: "hash",
    status,
    postpone_count: 0,
    requarantine_count: 0,
  };
}

function detail(record: QuarantineItemSummary, provider?: string): QuarantineItemResponse {
  return {
    record,
    encrypted: { encryption: provider === undefined ? {} : { provider } },
  } as unknown as QuarantineItemResponse;
}

function mount(
  item: QuarantineItemSummary,
  tokens: "host" | { read: string; review: string; cleanup: string } = "host",
  extra: {
    onReevaluated?: (record: QuarantineItemSummary) => void;
    hardwareKeyMode?: boolean;
    localKey?: ImportedKey;
    securityKeys?: import("../../src/lib/prfDecrypt").DecryptKeys;
    onKeyImported?: (imported: ImportedKey | null) => void;
  } = {},
) {
  const props = { item, tokens, onAction: vi.fn(), onClose: vi.fn(), onUnauthorized: vi.fn(), ...extra };
  const view = render(createElement(ItemDetail, props));
  return { ...props, view };
}

async function decryptLocally(): Promise<void> {
  fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
  fireEvent.click(screen.getByTestId("import-key"));
  fireEvent.click(await screen.findByTestId("decrypt"));
  await screen.findByTestId("payload");
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(crypto.importDecryptionKeyPem).mockResolvedValue(KEY);
  vi.mocked(crypto.recipientKeyIdFromPem).mockResolvedValue(KEY_ID);
  vi.mocked(crypto.decryptEnvelope).mockResolvedValue(PLAINTEXT);
});
afterEach(cleanup);

describe("ItemDetail loading", () => {
  it("signs out a host session on 401", async () => {
    vi.mocked(api.fetchItem).mockRejectedValue(new api.ApiError(401, "unauthorized", "expired"));
    const { onUnauthorized } = mount(summary("retain_request"));
    expect(await screen.findByText("unauthorized: expired")).toBeTruthy();
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it("reports non-API load failures generically", async () => {
    vi.mocked(api.fetchItem).mockRejectedValue(new Error("network"));
    const { onUnauthorized } = mount(summary("retain_request"), { read: "r", review: "rv", cleanup: "c" });
    expect(await screen.findByText("load failed")).toBeTruthy();
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("ignores a response for a deselected item", async () => {
    let resolve: (value: QuarantineItemResponse) => void = () => {};
    vi.mocked(api.fetchItem).mockReturnValueOnce(new Promise((r) => { resolve = r; }));
    vi.mocked(api.fetchItem).mockReturnValueOnce(new Promise(() => {}));
    const { view, onAction, onClose, onUnauthorized } = mount(summary("retain_request"));
    view.rerender(createElement(ItemDetail, {
      item: { ...summary("retain_request"), quarantine_id: "q_2" },
      tokens: "host", onAction, onClose, onUnauthorized,
    }));
    resolve(detail(summary("retain_request")));
    await Promise.resolve();
    expect(screen.queryByTestId("key-input")).toBeNull();
  });

  it("keeps a loaded item and its decrypted view when the session changes", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    const first = { read: "r", review: "rv", cleanup: "" };
    const { view, onAction, onClose } = mount(summary("retain_request"), first);
    await decryptLocally();
    view.rerender(createElement(ItemDetail, {
      item: summary("retain_request"), tokens: { ...first, review: "rv2" }, onAction, onClose, onUnauthorized: vi.fn(),
    }));
    await Promise.resolve();
    expect(api.fetchItem).toHaveBeenCalledOnce();
    expect(screen.getByTestId("payload").textContent).toContain("secret");
    vi.mocked(api.postponeItem).mockResolvedValue({});
    fireEvent.click(screen.getByTestId("postpone"));
    await waitFor(() => expect(onAction).toHaveBeenCalledWith("postponed q_1"));
    expect(vi.mocked(api.postponeItem).mock.calls[0]?.[0]).toEqual({ ...first, review: "rv2" });
  });

  it("loads again with the new session after a load that failed", async () => {
    const session = { kind: "hardware", token: "old", expiresAt: "2099-01-01T00:00:00Z", credential: "c", postponeStepUp: false } as const;
    vi.mocked(api.fetchItem)
      .mockRejectedValueOnce(new api.ApiError(401, "hardware_key_session_required", "sign in"))
      .mockResolvedValueOnce(detail(summary("retain_request")));
    const props = { item: summary("retain_request"), onAction: vi.fn(), onClose: vi.fn(), onUnauthorized: vi.fn() };
    const view = render(createElement(ItemDetail, { ...props, tokens: session }));
    expect(await screen.findByText(/The console session ended/)).toBeTruthy();
    expect(props.onUnauthorized).toHaveBeenCalledOnce();
    const renewed = { ...session, token: "new" };
    view.rerender(createElement(ItemDetail, { ...props, tokens: renewed }));
    expect(await screen.findByTestId("key-input")).toBeTruthy();
    expect(screen.queryByText(/The console session ended/)).toBeNull();
    expect(vi.mocked(api.fetchItem).mock.calls.map((call) => call[0])).toEqual([session, renewed]);
  });

  it("closes", () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    const { onClose } = mount(summary("retain_request"));
    fireEvent.click(screen.getByLabelText("close detail"));
    expect(onClose).toHaveBeenCalledOnce();
  });
});

describe("ItemDetail decryption", () => {
  it("imports a local key, drops the PEM, and decrypts", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    mount(summary("retain_request"));
    await decryptLocally();
    expect(crypto.importDecryptionKeyPem).toHaveBeenCalledWith("PEM");
    expect(crypto.recipientKeyIdFromPem).toHaveBeenCalledWith("PEM");
    expect(crypto.decryptEnvelope).toHaveBeenCalledWith(expect.anything(), KEY, KEY_ID);
    expect(screen.getByTestId("payload").textContent).toContain("secret");
  });

  it.each([
    [new crypto.DecryptError("bad key"), "bad key"],
    [new Error("boom"), "key import failed"],
  ])("reports key import failure %#", async (error, message) => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(crypto.importDecryptionKeyPem).mockRejectedValue(error);
    mount(summary("retain_request"));
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    expect(await screen.findByText(message)).toBeTruthy();
  });

  it("replaces a cached session key", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    const onKeyImported = vi.fn();
    render(createElement(ItemDetail, {
      item: summary("retain_request"), tokens: "host", onAction: vi.fn(), onClose: vi.fn(), onUnauthorized: vi.fn(),
      localKey: { key: KEY, keyId: KEY_ID }, onKeyImported,
    }));
    fireEvent.click(await screen.findByTestId("replace-key"));
    expect(onKeyImported).toHaveBeenCalledWith(null);
    expect(screen.getByTestId("key-input")).toBeTruthy();
    expect(screen.queryByTestId("decrypt")).toBeNull();
  });

  it("drops a key import that finishes after the detail closes", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    let resolve: (key: CryptoKey) => void = () => {};
    vi.mocked(crypto.importDecryptionKeyPem).mockReturnValue(new Promise((r) => { resolve = r; }));
    const onKeyImported = vi.fn();
    const view = render(createElement(ItemDetail, {
      item: summary("retain_request"), tokens: "host", onAction: vi.fn(), onClose: vi.fn(), onUnauthorized: vi.fn(),
      onKeyImported,
    }));
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    view.unmount();
    resolve(KEY);
    await waitFor(() => expect(crypto.recipientKeyIdFromPem).toHaveBeenCalled());
    await Promise.resolve();
    expect(onKeyImported).not.toHaveBeenCalled();
  });

  it("reports decryption failure", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(crypto.decryptEnvelope).mockRejectedValue(new Error("tampered"));
    mount(summary("retain_request"));
    fireEvent.change(await screen.findByTestId("key-input"), { target: { value: "PEM" } });
    fireEvent.click(screen.getByTestId("import-key"));
    fireEvent.click(await screen.findByTestId("decrypt"));
    expect(await screen.findByText("decryption failed")).toBeTruthy();
  });

  it("decrypts through the review agent when no key is in the tab", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(decryptWithReviewAgent).mockResolvedValue({ decrypted: PLAINTEXT });
    mount(summary("retain_request"));
    fireEvent.change(await screen.findByTestId("agent-credential"), { target: { value: "x".repeat(32) } });
    fireEvent.click(screen.getByTestId("decrypt-agent"));
    await screen.findByTestId("payload");
    expect(decryptWithReviewAgent).toHaveBeenCalledWith(expect.anything(), "x".repeat(32));
  });

  it("offers only the review agent in hardware-key mode", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(decryptWithReviewAgent).mockResolvedValue({ decrypted: PLAINTEXT, keyId: KEY_ID });
    mount(summary("retain_request"), "host", { hardwareKeyMode: true, localKey: { key: KEY, keyId: KEY_ID } });
    fireEvent.change(await screen.findByTestId("agent-credential"), { target: { value: "x".repeat(32) } });
    for (const hidden of ["key-input", "import-key", "use-agent", "decrypt", "replace-key"]) {
      expect(screen.queryByTestId(hidden)).toBeNull();
    }
    fireEvent.click(screen.getByTestId("decrypt-agent"));
    await screen.findByTestId("payload");
    expect(screen.getByTestId("decrypted-with").textContent).toContain("review agent");
    expect(decryptWithReviewAgent).toHaveBeenCalledWith(expect.anything(), "x".repeat(32));
    expect(crypto.importDecryptionKeyPem).not.toHaveBeenCalled();
    expect(crypto.decryptEnvelope).not.toHaveBeenCalled();
  });

  it("decrypts with a security key in hardware-key mode and explains an older item", async () => {
    const decryptKey = { credential: "c".repeat(64), credential_id: "AQ", key_id: KEY_ID, encrypted_private_key: "AA", created_at: "", algorithm: "RSA-OAEP-SHA256" as const };
    const securityKeys = { available: true, rpId: "localhost", algorithm: "RSA-OAEP-SHA256" as const, keys: [decryptKey] };
    const withRecipients = (...keyIds: string[]) =>
      ({
        record: summary("retain_request"),
        encrypted: { version: 2, encryption: { wrapped_keys: keyIds.map((key_id) => ({ key_id, wrapped_key_b64: "AA==" })) } },
      }) as unknown as QuarantineItemResponse;
    vi.mocked(api.fetchItem).mockResolvedValue(withRecipients("b".repeat(64), KEY_ID));
    const onKeyImported = vi.fn();
    const first = mount(summary("retain_request"), "host", { hardwareKeyMode: true, securityKeys, onKeyImported });
    vi.mocked(prfDecrypt.unlockDecryptKey).mockRejectedValueOnce(new HardwareKeyError("hardware_key_cancelled", "prompt cancelled"));
    fireEvent.click(await screen.findByTestId("decrypt-security-key"));
    expect(await screen.findByText("prompt cancelled")).toBeTruthy();
    expect(screen.queryByTestId("security-key-hint")).toBeNull();

    vi.mocked(prfDecrypt.unlockDecryptKey).mockResolvedValueOnce({ key: KEY, keyId: KEY_ID });
    fireEvent.click(screen.getByTestId("decrypt-security-key"));
    await screen.findByTestId("payload");
    expect(prfDecrypt.unlockDecryptKey).toHaveBeenLastCalledWith("localhost", [decryptKey]);
    expect(crypto.decryptEnvelope).toHaveBeenCalledWith(expect.anything(), KEY, KEY_ID);
    expect(onKeyImported).toHaveBeenCalledWith({ key: KEY, keyId: KEY_ID });
    expect(screen.getByTestId("decrypted-with").textContent).toContain("security key");
    first.view.unmount();

    // An item from before the security key could decrypt has no wrapped key for it.
    vi.mocked(api.fetchItem).mockResolvedValue(withRecipients("b".repeat(64)));
    mount(summary("retain_request"), "host", { hardwareKeyMode: true, securityKeys, localKey: { key: KEY, keyId: KEY_ID } });
    expect((await screen.findByTestId("security-key-hint")).textContent).toContain(
      "Quarantined before security-key decryption was enabled. Use the review agent.",
    );
    expect(screen.queryByTestId("decrypt-security-key")).toBeNull();
    expect(screen.getByTestId("agent-credential")).toBeTruthy();
  });

  it("does not decrypt when the selection changes during the security key prompt", async () => {
    const decryptKey = { credential: "c".repeat(64), credential_id: "AQ", key_id: KEY_ID, encrypted_private_key: "AA", created_at: "", algorithm: "RSA-OAEP-SHA256" as const };
    const securityKeys = { available: true, rpId: "localhost", algorithm: "RSA-OAEP-SHA256" as const, keys: [decryptKey] };
    const withRecipient = (record: QuarantineItemSummary) =>
      ({
        record,
        encrypted: { version: 2, encryption: { wrapped_keys: [{ key_id: KEY_ID, wrapped_key_b64: "AA==" }] } },
      }) as unknown as QuarantineItemResponse;
    const second = { ...summary("retain_request"), quarantine_id: "q_2" };
    vi.mocked(api.fetchItem).mockResolvedValueOnce(withRecipient(summary("retain_request")));
    vi.mocked(api.fetchItem).mockResolvedValueOnce(withRecipient(second));
    let unlock: (value: ImportedKey) => void = () => {};
    vi.mocked(prfDecrypt.unlockDecryptKey).mockReturnValueOnce(new Promise((r) => { unlock = r; }));
    const { view, onAction, onClose, onUnauthorized } = mount(summary("retain_request"), "host", { hardwareKeyMode: true, securityKeys });
    fireEvent.click(await screen.findByTestId("decrypt-security-key"));
    view.rerender(createElement(ItemDetail, {
      item: second, tokens: "host", onAction, onClose, onUnauthorized, hardwareKeyMode: true, securityKeys,
    }));
    await screen.findByTestId("decrypt-security-key");
    unlock({ key: KEY, keyId: KEY_ID });
    await new Promise((r) => setTimeout(r, 0));
    expect(crypto.decryptEnvelope).not.toHaveBeenCalled();
    expect(screen.queryByTestId("payload")).toBeNull();
  });

  it("offers the pasted key and the review agent with hardware-key mode off", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    mount(summary("retain_request"), "host", { hardwareKeyMode: false });
    expect(await screen.findByTestId("key-input")).toBeTruthy();
    expect(screen.getByTestId("import-key")).toBeTruthy();
    expect(screen.queryByTestId("use-agent")).toBeNull();
    expect(screen.getByTestId("agent-credential")).toBeTruthy();
    await decryptLocally();
    expect(crypto.importDecryptionKeyPem).toHaveBeenCalledWith("PEM");
    expect(screen.getByTestId("decrypted-with").textContent).toContain("local key");
  });
});

describe("ItemDetail actions", () => {
  it("approves after decryption and confirmation", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.approveItem).mockResolvedValue({});
    const { onAction } = mount(summary("retain_request"));
    await decryptLocally();
    fireEvent.click(screen.getByTestId("approve-open"));
    fireEvent.click(screen.getByTestId("confirm-action"));
    await waitFor(() => expect(onAction).toHaveBeenCalledWith("approved q_1"));
    expect(api.approveItem).toHaveBeenCalledWith("host", "q_1", PLAINTEXT);
  });

  it("clears stale plaintext and refreshes evidence after an approval hash mismatch", async () => {
    const original = summary("retain_request");
    const updated = { ...original, sha256: "new-hash" };
    vi.mocked(api.fetchItem)
      .mockResolvedValueOnce(detail(original))
      .mockResolvedValueOnce(detail(updated));
    vi.mocked(api.approveItem).mockRejectedValueOnce(
      new api.ApiError(409, "quarantine_hash_mismatch", "quarantine item changed"),
    );
    const { onAction } = mount(original);
    await decryptLocally();
    fireEvent.click(screen.getByTestId("approve-open"));
    fireEvent.click(screen.getByTestId("confirm-action"));

    expect(await screen.findByText("new-hash")).toBeTruthy();
    const message = screen.getByText("The decrypted content does not match the stored item. Decrypt the item again and retry.");
    expect(message.getAttribute("title")).toBe("quarantine_hash_mismatch");
    expect(screen.queryByTestId("payload")).toBeNull();
    expect(screen.queryByTestId("confirm-bar")).toBeNull();
    expect(screen.getByTestId<HTMLButtonElement>("approve-open").disabled).toBe(true);
    expect(api.approveItem).toHaveBeenCalledOnce();
    expect(onAction).not.toHaveBeenCalled();
  });

  it("cancels a pending confirmation", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    mount(summary("retain_request"));
    fireEvent.click(await screen.findByTestId("reject-open"));
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("confirm-bar")).toBeNull();
    expect(api.rejectItem).not.toHaveBeenCalled();
  });

  it("postpones without confirmation", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.postponeItem).mockResolvedValue({});
    const { onAction } = mount(summary("retain_request"));
    fireEvent.click(await screen.findByTestId("postpone"));
    await waitFor(() => expect(onAction).toHaveBeenCalledWith("postponed q_1"));
  });

  it.each([
    ["reconcile-applied-open", "confirmed_applied"],
    ["reconcile-not-applied-open", "confirmed_not_applied"],
  ] as const)("reconciles via %s", async (button, action) => {
    const record = summary("retain_request", "review_side_effect_started");
    vi.mocked(api.fetchItem).mockResolvedValue(detail(record));
    vi.mocked(api.reconcileItem).mockResolvedValue({
      reconciled: true, action, quarantine_id: "q_1", status: "approved",
    });
    const { onAction } = mount(record);
    fireEvent.click(await screen.findByTestId(button));
    fireEvent.click(screen.getByTestId("confirm-action"));
    await waitFor(() => expect(onAction).toHaveBeenCalledWith(`reconciled q_1 (${action})`));
  });

  it("surfaces an API failure, resets the confirmation, and signs out on 401", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.rejectItem).mockRejectedValue(new api.ApiError(401, "unauthorized", "expired"));
    const { onUnauthorized, onAction } = mount(summary("retain_request"));
    fireEvent.click(await screen.findByTestId("reject-open"));
    fireEvent.click(screen.getByTestId("confirm-action"));
    expect(await screen.findByText("unauthorized: expired")).toBeTruthy();
    expect(onUnauthorized).toHaveBeenCalledOnce();
    expect(onAction).not.toHaveBeenCalled();
    expect(screen.queryByTestId("confirm-bar")).toBeNull();
  });

  it("reports non-API action failures generically", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.postponeItem).mockRejectedValue(new Error("network"));
    mount(summary("retain_request"));
    fireEvent.click(await screen.findByTestId("postpone"));
    expect(await screen.findByText("action failed")).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/dismiss/i));
    expect(screen.queryByText("action failed")).toBeNull();
  });
});

describe("ItemDetail scan with the current rules", () => {
  const reevaluation = { would_pass: true, evaluated_at: "2026-01-02T00:00:00Z", sha256: "hash", scanner_policy: "p", findings: [] };

  it("offers no scan before decryption or for a security event", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("security_event")));
    mount(summary("security_event"));
    await decryptLocally();
    expect(screen.queryByTestId("reevaluate")).toBeNull();
    expect(screen.queryByTestId("current-rules")).toBeNull();
  });

  it("sends the decrypted object, shows the result, and keeps the item open", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.reevaluateItem).mockResolvedValue({
      reevaluated: true, quarantine_id: "q_1", would_pass: true, reevaluation, scan_findings: [],
    });
    const onReevaluated = vi.fn();
    const { onAction } = mount(summary("retain_request"), "host", { onReevaluated });
    expect(screen.queryByTestId("reevaluate")).toBeNull();
    await decryptLocally();
    fireEvent.click(screen.getByTestId("reevaluate"));
    expect((await screen.findByTestId("reevaluation-result")).textContent).toContain("This item passes the current rules.");
    expect(api.reevaluateItem).toHaveBeenCalledWith("host", "q_1", PLAINTEXT);
    expect(onReevaluated).toHaveBeenCalledWith({ ...summary("retain_request"), reevaluation });
    expect(onAction).not.toHaveBeenCalled();
    expect(screen.getByTestId("payload").textContent).toContain("secret");
    expect(screen.getByTestId<HTMLButtonElement>("approve-open").disabled).toBe(false);
  });

  it("shows the findings of an item that is still held", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.reevaluateItem).mockResolvedValue({
      reevaluated: true,
      quarantine_id: "q_1",
      would_pass: false,
      reevaluation: { ...reevaluation, would_pass: false, findings: [{ matched: "sk-1", reason: "secret_like" }] },
      scan_findings: [{ rule: "sk-1", category: "secret_like", excerpts: ["secret"] }],
    });
    mount(summary("retain_request"));
    await decryptLocally();
    fireEvent.click(screen.getByTestId("reevaluate"));
    expect((await screen.findByTestId("reevaluation-result")).textContent).toContain("The current rules still hold this item.");
    expect(screen.getByTestId("reevaluation-findings").textContent).toContain("Looks like a secret or a credential");
  });

  it("reports a failed scan and an ended session", async () => {
    vi.mocked(api.fetchItem).mockResolvedValue(detail(summary("retain_request")));
    vi.mocked(api.reevaluateItem).mockRejectedValue(new api.ApiError(401, "unauthorized", "expired"));
    const { onUnauthorized } = mount(summary("retain_request"));
    await decryptLocally();
    fireEvent.click(screen.getByTestId("reevaluate"));
    expect(await screen.findByText("unauthorized: expired")).toBeTruthy();
    expect(onUnauthorized).toHaveBeenCalledOnce();
    expect(screen.getByTestId<HTMLButtonElement>("reevaluate").disabled).toBe(false);
    expect(screen.queryByTestId("reevaluation-result")).toBeNull();
  });
});

describe("confirmation dialog", () => {
  const noop = () => {};
  const buttons = {
    canReview: true, canApprove: false, canReject: false, canReconcile: false, canFinalize: false,
    kind: "retain_request" as const, supportsApproval: true, hasDecrypted: true, authorized: true, busy: false,
    onOpenAction: noop, onRunAction: noop,
  };

  it("opens a modal dialog over the buttons and closes on Escape", () => {
    const onCancel = vi.fn();
    render(createElement(ActionBar, { ...buttons, visible: true, pendingAction: "reject", onCancel }));
    const dialog = screen.getByRole("dialog", { name: "Confirm" });
    expect(dialog.dataset["testid"]).toBe("confirm-bar");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.textContent).toContain("Reject this write?");
    // A portal keeps the dialog above the sticky and fixed bars of the page.
    expect(dialog.closest("[data-testid=actions]")).toBeNull();
    expect(document.activeElement?.textContent).toBe("Cancel");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledOnce();
  });

  it("makes the page behind it inert until it closes", () => {
    const { container, rerender } = render(createElement(ActionBar, { ...buttons, visible: true, pendingAction: "reject", onCancel: noop }));
    // The page (the render container) cannot take focus or clicks; the dialog can.
    expect(container.hasAttribute("inert")).toBe(true);
    expect(screen.getByRole("dialog").closest("[inert]")).toBeNull();
    rerender(createElement(ActionBar, { ...buttons, visible: true, pendingAction: null, onCancel: noop }));
    expect(container.hasAttribute("inert")).toBe(false);
  });

  it("disables confirmation while busy", () => {
    render(createElement(ConfirmBar, { pendingAction: "approve", kind: "retain_request", busy: true, onConfirm: noop, onCancel: noop }));
    expect(screen.getByTestId("confirm-action").textContent).toBe("working...");
    expect(screen.getByTestId<HTMLButtonElement>("confirm-action").disabled).toBe(true);
  });
});
