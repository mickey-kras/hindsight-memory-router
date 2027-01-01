// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DecryptedQuarantineObject, MaskPreviewResponse, QuarantineItemSummary } from "../../src/lib/types";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  previewMask: vi.fn(),
  approveMaskedItem: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { HardwareKeyError } = await import("../../src/lib/hardwareKey");
const { canMask, MaskApprove } = await import("../../src/components/MaskApprove");

const RECORD: QuarantineItemSummary = {
  quarantine_id: "q_1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "retain_request",
  reason: "suspicious_content",
  sha256: "hash",
  status: "pending",
  postpone_count: 0,
  requarantine_count: 0,
};
const DECRYPTED = { quarantine_id: "q_1", created_at: "", reason: "suspicious_content", payload: {} } as DecryptedQuarantineObject;
const PREVIEW: MaskPreviewResponse = {
  quarantine_id: "q_1",
  would_pass: true,
  masked_sha256: "masked",
  counts: { "card number": 1, "key or token": 2 },
  replacements: [{ path: "/items/0/content", label: "card number", length: 19, before: "pay with ", after: " today" }],
  remaining_findings: [],
};

function mount(keyId?: string) {
  const props = {
    tokens: "host" as const,
    record: RECORD,
    decrypted: DECRYPTED,
    ...(keyId === undefined ? {} : { keyId }),
    disabled: false,
    onAction: vi.fn(),
    onUnauthorized: vi.fn(),
  };
  const view = render(createElement(MaskApprove, props));
  return { ...props, view };
}

beforeEach(() => {
  vi.clearAllMocks();
});
afterEach(cleanup);

describe("MaskApprove", () => {
  it("applies only to an open write held for its content", () => {
    expect(canMask(RECORD)).toBe(true);
    expect(canMask({ ...RECORD, status: "postponed", reason: "scan_incomplete" })).toBe(true);
    expect(canMask({ ...RECORD, kind: "recall_request" })).toBe(false);
    expect(canMask({ ...RECORD, reason: "unknown_writer" })).toBe(false);
    expect(canMask({ ...RECORD, status: "review_side_effect_completed" })).toBe(false);
  });

  it("stores the previewed text only after the confirmation", async () => {
    vi.mocked(api.previewMask).mockResolvedValue(PREVIEW);
    vi.mocked(api.approveMaskedItem).mockResolvedValue({ approved: true });
    const { onAction } = mount("key");
    fireEvent.click(screen.getByTestId("mask-open"));
    expect((await screen.findByTestId("mask-counts")).textContent).toBe("1 × card number, 2 × key or token");
    expect(screen.getByTestId("mask-list").textContent).toBe("pay with [masked: card number] today");
    expect(screen.getByText("The list shows the first 1 of 3.")).toBeTruthy();
    expect(api.approveMaskedItem).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByTestId("mask-confirm"));
    await waitFor(() => expect(onAction).toHaveBeenCalledWith("approved q_1 with 3 masked"));
    expect(api.approveMaskedItem).toHaveBeenCalledWith("host", "q_1", DECRYPTED, {
      expectedSha256: "hash",
      maskedSha256: "masked",
      keyId: "key",
    });
  });

  it("offers no confirmation while a finding remains or nothing can be masked", async () => {
    vi.mocked(api.previewMask).mockResolvedValueOnce({
      ...PREVIEW,
      would_pass: false,
      remaining_findings: [
        { rule: "ignore previous instructions", category: "prompt_injection", excerpts: [] },
        { rule: "ignore previous instructions", category: "prompt_injection", excerpts: [] },
      ],
    });
    mount();
    fireEvent.click(screen.getByTestId("mask-open"));
    expect(await screen.findByText(/Still found: ignore previous instructions\./)).toBeTruthy();
    expect(screen.queryByTestId("mask-confirm")).toBeNull();
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("mask-dialog")).toBeNull();

    vi.mocked(api.previewMask).mockResolvedValueOnce({ ...PREVIEW, would_pass: false, counts: {}, replacements: [] });
    fireEvent.click(screen.getByTestId("mask-open"));
    expect(await screen.findByTestId("mask-none")).toBeTruthy();
    expect(screen.queryByTestId("mask-confirm")).toBeNull();
  });

  it("shows a refusal and keeps the item open", async () => {
    vi.mocked(api.previewMask).mockResolvedValue(PREVIEW);
    vi.mocked(api.approveMaskedItem).mockRejectedValueOnce(new api.ApiError(409, "mask_changed", "changed"));
    const { onAction, onUnauthorized } = mount();
    fireEvent.click(screen.getByTestId("mask-open"));
    fireEvent.click(await screen.findByTestId("mask-confirm"));
    expect(await screen.findByText(/differs from the preview/)).toBeTruthy();
    vi.mocked(api.approveMaskedItem).mockRejectedValueOnce(new HardwareKeyError("hardware_key_cancelled", "cancelled"));
    fireEvent.click(screen.getByTestId("mask-confirm"));
    expect(await screen.findByText("cancelled")).toBeTruthy();
    vi.mocked(api.approveMaskedItem).mockRejectedValueOnce(new api.ApiError(401, "unauthorized", "expired"));
    fireEvent.click(screen.getByTestId("mask-confirm"));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledOnce());
    expect(onAction).not.toHaveBeenCalled();
  });

  it("drops a preview that arrives after the item closed", async () => {
    let resolve: (value: MaskPreviewResponse) => void = () => {};
    vi.mocked(api.previewMask).mockReturnValue(new Promise((done) => { resolve = done; }));
    const { view, onUnauthorized } = mount();
    fireEvent.click(screen.getByTestId("mask-open"));
    view.unmount();
    resolve(PREVIEW);
    await Promise.resolve();
    expect(screen.queryByTestId("mask-dialog")).toBeNull();
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});
