// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminTokens } from "../../src/lib/api";
import { ApiError } from "../../src/lib/http";
import { encodeUploadHeader, intakeUploadPath, sha256Hex } from "../../src/lib/intake";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  uploadIntakeFile: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { UploadSection } = await import("../../src/components/IntakeUpload");

const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "" };
const handlers = { onStart: vi.fn(), onError: vi.fn(), onUploaded: vi.fn(), onChanged: vi.fn() };
const BOOK = new File(["book"], "guide.epub");
const NOTES = new File(["notes"], "<b>notes</b>.txt");

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.uploadIntakeFile).mockResolvedValue({ document_id: "upload:books:aa", status: "received" });
});
afterEach(cleanup);

function renderSection(sources: readonly string[] = ["books"], session: AdminTokens = TOKENS) {
  return render(createElement(UploadSection, { session, sources, ...handlers }));
}

function choose(files: File[]) {
  fireEvent.change(screen.getByTestId("intake-upload-files"), { target: { files } });
}

describe("UploadSection", () => {
  it("renders nothing without an upload source, and needs a review token", () => {
    const { unmount } = renderSection([]);
    expect(screen.queryByTestId("intake-upload")).toBeNull();
    unmount();
    renderSection(["books"], { read: "r", review: "", cleanup: "" });
    expect(screen.getByTestId<HTMLButtonElement>("intake-upload-open").disabled).toBe(true);
  });

  it("sends one file with its title and metadata to the only source", async () => {
    renderSection();
    fireEvent.click(screen.getByTestId("intake-upload-open"));
    expect(screen.queryByTestId("intake-upload-source")).toBeNull();
    const send = screen.getByTestId<HTMLButtonElement>("intake-upload-send");
    expect(send.disabled).toBe(true);
    choose([BOOK]);
    fireEvent.change(screen.getByTestId("intake-upload-title"), { target: { value: " A Field Guide " } });
    fireEvent.change(screen.getByTestId("intake-upload-author"), { target: { value: "Ann Writer" } });
    fireEvent.change(screen.getByTestId("intake-upload-isbn"), { target: { value: "978-0-00-000000-2" } });
    fireEvent.click(send);
    await waitFor(() => expect(handlers.onUploaded).toHaveBeenCalled());
    expect(api.uploadIntakeFile).toHaveBeenCalledWith(TOKENS, "books", BOOK, {
      title: "A Field Guide",
      metadata: { author: "Ann Writer", isbn: "978-0-00-000000-2" },
    });
    expect(handlers.onChanged).toHaveBeenCalled();
    expect(screen.getByTestId("intake-upload-results").textContent).toBe("guide.epub: accepted");
  });

  it("sends several files one at a time and shows each result in plain words", async () => {
    vi.mocked(api.uploadIntakeFile)
      .mockRejectedValueOnce(new ApiError(409, "intake_duplicate", "this content was already uploaded"))
      .mockRejectedValueOnce(new ApiError(400, "invalid_request", "the file is empty"))
      .mockRejectedValueOnce(new TypeError("x"));
    const { container } = renderSection(["books", "docs"]);
    fireEvent.click(screen.getByTestId("intake-upload-open"));
    choose([BOOK, NOTES, BOOK]);
    // A source is necessary when the router has more than one.
    expect(screen.getByTestId<HTMLButtonElement>("intake-upload-send").disabled).toBe(true);
    expect(screen.queryByTestId("intake-upload-title")).toBeNull();
    fireEvent.change(screen.getByTestId("intake-upload-source"), { target: { value: "docs" } });
    fireEvent.submit(screen.getByTestId("intake-upload-form"));
    await waitFor(() => expect(api.uploadIntakeFile).toHaveBeenCalledTimes(3));
    expect(api.uploadIntakeFile).toHaveBeenNthCalledWith(2, TOKENS, "docs", NOTES, {});
    const results = await screen.findByTestId("intake-upload-results");
    await waitFor(() => expect(results.querySelectorAll("li")).toHaveLength(3));
    expect(results.textContent).toContain("guide.epub: duplicate: the source already has this file");
    expect(results.textContent).toContain("<b>notes</b>.txt: the file is empty");
    expect(results.textContent).toContain("guide.epub: not sent");
    expect(container.querySelector("[data-testid=intake-upload-results] b")).toBeNull();
    // A failure that is not an answer of the router goes to the page also.
    expect(handlers.onError).toHaveBeenCalledTimes(1);
    // Nothing was accepted, so the page does not load the documents again.
    expect(handlers.onUploaded).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("intake-upload-close"));
    expect(screen.queryByTestId("intake-upload-form")).toBeNull();
  });

  it("stops at an expired session", async () => {
    const expired = new ApiError(401, "authentication_required", "authentication required");
    vi.mocked(api.uploadIntakeFile).mockRejectedValue(expired);
    render(createElement(UploadSection, { session: "host", sources: ["books"], ...handlers }));
    fireEvent.click(screen.getByTestId("intake-upload-open"));
    choose([BOOK, NOTES]);
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    await waitFor(() => expect(handlers.onError).toHaveBeenCalledWith(expired, "could not upload the file"));
    expect(api.uploadIntakeFile).toHaveBeenCalledTimes(1);
  });
});

describe("upload helpers", () => {
  it("encodes the header as base64url of UTF-8 JSON", () => {
    const encoded = encodeUploadHeader({ filename: "Žluťoučký kůň?.txt", n: 1 });
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
    const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
    const bytes = Uint8Array.from(binary, (char) => char.codePointAt(0) ?? 0);
    expect(JSON.parse(new TextDecoder().decode(bytes))).toEqual({ filename: "Žluťoučký kůň?.txt", n: 1 });
  });

  it("computes the SHA-256 and the path of a source", async () => {
    expect(await sha256Hex(new TextEncoder().encode("abc").buffer)).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(intakeUploadPath("my books")).toBe("/admin/intake/sources/my%20books/uploads");
  });
});
