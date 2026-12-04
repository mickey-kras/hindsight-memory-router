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

const hardwareKey = await import("../../src/lib/hardwareKey");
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
});
