// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FindingException, HardwareSession } from "../../src/lib/hardwareKey";

vi.mock("../../src/lib/hardwareKey", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/hardwareKey")>()),
  listExceptions: vi.fn(),
  createException: vi.fn(),
  revokeException: vi.fn(),
}));

const hardwareKey = await import("../../src/lib/hardwareKey");
const { ExceptionForm, ExceptionsPanel } = await import("../../src/components/ExceptionsPanel");

const SESSION: HardwareSession = {
  kind: "hardware",
  token: `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`,
  expiresAt: "2099-01-01T00:00:00Z",
  credential: "c".repeat(64),
  postponeStepUp: false,
};
const ACTIVE: FindingException = {
  exception_id: "0f8fad5b-d9cb-469f-a165-70867728950e",
  created_at: "2026-12-01T00:00:00Z",
  expires_at: "2099-01-01T00:00:00Z",
  writer_id: "claude-code",
  bank_id: null,
  category: "prompt_injection",
  rule: "<tool>",
  max_uses: 20,
  uses: 3,
  created_by: "hardware_key:x",
  source_quarantine_id: "q_0123456789abcdef",
  revoked_at: null,
  revoked_by: null,
};
const REVOKED: FindingException = {
  ...ACTIVE,
  exception_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  revoked_at: "2026-12-02T00:00:00Z",
  revoked_by: "hardware_key:x",
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(hardwareKey.listExceptions).mockResolvedValue([ACTIVE, REVOKED]);
});
afterEach(cleanup);

describe("ExceptionsPanel", () => {
  it("lists exceptions and revokes only an active one", async () => {
    const onChanged = vi.fn();
    render(createElement(ExceptionsPanel, { session: SESSION, onUnauthorized: vi.fn(), onChanged }));
    const active = await screen.findByTestId(`exception-${ACTIVE.exception_id}`);
    expect(active.textContent).toContain("claude-code in all banks");
    expect(active.textContent).toContain("3 of 20 uses");
    expect(screen.getByTestId(`exception-${REVOKED.exception_id}`).textContent).toContain("Revoked");
    expect(screen.queryByTestId(`revoke-exception-${REVOKED.exception_id}`)).toBeNull();

    vi.mocked(hardwareKey.revokeException).mockResolvedValueOnce({ ...ACTIVE, revoked_at: "2026-12-03T00:00:00Z" });
    fireEvent.click(screen.getByTestId(`revoke-exception-${ACTIVE.exception_id}`));
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(hardwareKey.revokeException).toHaveBeenCalledWith(SESSION, ACTIVE.exception_id);
  });
});

describe("ExceptionForm", () => {
  it("creates a bank-scoped exception with the expiry and the use limit", async () => {
    const onDone = vi.fn();
    const request = { quarantine_id: "q_1", category: "prompt_injection", rule: "<tool>", excerpt: "<tool>" };
    render(createElement(ExceptionForm, { session: SESSION, request, writer: "claude-code", onDone, onCancel: vi.fn(), onUnauthorized: vi.fn() }));
    fireEvent.change(screen.getByTestId("exception-days"), { target: { value: "31" } });
    expect(screen.getByTestId<HTMLButtonElement>("exception-create").disabled).toBe(true);
    fireEvent.change(screen.getByTestId("exception-days"), { target: { value: "3" } });
    fireEvent.change(screen.getByTestId("exception-uses"), { target: { value: "5" } });

    vi.mocked(hardwareKey.createException).mockResolvedValueOnce(ACTIVE);
    fireEvent.click(screen.getByTestId("exception-create"));
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
    expect(hardwareKey.createException).toHaveBeenCalledWith(SESSION, {
      ...request,
      bank_scoped: true,
      expires_in_days: 3,
      max_uses: 5,
    });
  });
});
