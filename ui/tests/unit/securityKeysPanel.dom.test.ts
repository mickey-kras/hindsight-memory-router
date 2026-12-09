// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EnrolledKey, HardwareSession } from "../../src/lib/hardwareKey";

vi.mock("../../src/lib/hardwareKey", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/hardwareKey")>()),
  listKeys: vi.fn(),
  enrollKey: vi.fn(),
}));

vi.mock("../../src/lib/prfDecrypt", () => ({ enableDecryption: vi.fn() }));

const hardwareKey = await import("../../src/lib/hardwareKey");
const prfDecrypt = await import("../../src/lib/prfDecrypt");
const { SecurityKeysPanel } = await import("../../src/components/SecurityKeysPanel");

const SESSION: HardwareSession = {
  kind: "hardware",
  token: `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`,
  expiresAt: "2099-01-01T00:00:00Z",
  credential: "c".repeat(64),
  postponeStepUp: false,
};
const KEY: EnrolledKey = { credential: "d".repeat(64), label: "backup", created_at: "2026-01-01T00:00:00Z", last_used_at: null };

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(hardwareKey.listKeys).mockResolvedValue([]);
});
afterEach(cleanup);

describe("SecurityKeysPanel", () => {
  it("reports a key change to the parent, and no change after a failure", async () => {
    const onChanged = vi.fn();
    render(createElement(SecurityKeysPanel, { session: SESSION, hardwareKeyMode: true, onUnauthorized: vi.fn(), onChanged }));
    vi.mocked(hardwareKey.enrollKey).mockRejectedValueOnce(new hardwareKey.HardwareKeyError("hardware_key_failed", "cancelled"));
    fireEvent.change(await screen.findByTestId("key-label"), { target: { value: "backup" } });
    fireEvent.click(screen.getByTestId("enroll-key"));
    expect(await screen.findByText(/cancelled/)).toBeTruthy();
    expect(onChanged).not.toHaveBeenCalled();

    vi.mocked(hardwareKey.enrollKey).mockResolvedValueOnce(KEY);
    fireEvent.click(screen.getByTestId("enroll-key"));
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
  });

  it("enables decryption for a key and marks a key that decrypts", async () => {
    const other: EnrolledKey = { ...KEY, credential: "e".repeat(64), label: "desk" };
    vi.mocked(hardwareKey.listKeys).mockResolvedValue([KEY, other]);
    const decryptKeys = {
      available: true,
      rpId: "localhost",
      algorithm: "RSA-OAEP-SHA256" as const,
      keys: [{ credential: other.credential, credential_id: "AQ", key_id: "f".repeat(64), encrypted_private_key: "AA", created_at: "", algorithm: "RSA-OAEP-SHA256" as const }],
    };
    const onChanged = vi.fn();
    render(createElement(SecurityKeysPanel, { session: SESSION, hardwareKeyMode: true, onUnauthorized: vi.fn(), onChanged, decryptKeys }));
    expect((await screen.findByTestId(`decrypts-${other.credential}`)).textContent).toBe("Decrypts new items");
    expect(screen.queryByTestId(`enable-decrypt-${other.credential}`)).toBeNull();
    expect(screen.getByTestId("decrypt-keys-note").textContent).toContain("only the items quarantined after");
    vi.mocked(prfDecrypt.enableDecryption).mockResolvedValueOnce(decryptKeys.keys[0]!);
    fireEvent.click(screen.getByTestId(`enable-decrypt-${KEY.credential}`));
    expect(await screen.findByText("backup decrypts the items quarantined from now on")).toBeTruthy();
    expect(prfDecrypt.enableDecryption).toHaveBeenCalledWith(SESSION, "localhost", KEY.credential, "RSA-OAEP-SHA256");
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("offers ML-KEM decryption to a key that has only an RSA decrypt key", async () => {
    vi.mocked(hardwareKey.listKeys).mockResolvedValue([KEY]);
    const rsaKey = { credential: KEY.credential, credential_id: "AQ", key_id: "f".repeat(64), encrypted_private_key: "AA", created_at: "", algorithm: "RSA-OAEP-SHA256" as const };
    const decryptKeys = { available: true, rpId: "localhost", algorithm: "ML-KEM-768" as const, keys: [rsaKey] };
    render(createElement(SecurityKeysPanel, { session: SESSION, hardwareKeyMode: true, onUnauthorized: vi.fn(), decryptKeys }));
    vi.mocked(prfDecrypt.enableDecryption).mockResolvedValueOnce({ ...rsaKey, algorithm: "ML-KEM-768" });
    fireEvent.click(await screen.findByTestId(`enable-decrypt-${KEY.credential}`));
    await waitFor(() => expect(prfDecrypt.enableDecryption).toHaveBeenCalledWith(SESSION, "localhost", KEY.credential, "ML-KEM-768"));
  });

  it("shows no decryption control when the router offers none", async () => {
    vi.mocked(hardwareKey.listKeys).mockResolvedValue([KEY]);
    render(createElement(SecurityKeysPanel, { session: SESSION, hardwareKeyMode: true, onUnauthorized: vi.fn(), decryptKeys: { available: false, rpId: "localhost", algorithm: "RSA-OAEP-SHA256" as const, keys: [] } }));
    await screen.findByTestId(`key-${KEY.credential}`);
    expect(screen.queryByTestId(`enable-decrypt-${KEY.credential}`)).toBeNull();
    expect(screen.queryByTestId("decrypt-keys-note")).toBeNull();
  });
});
