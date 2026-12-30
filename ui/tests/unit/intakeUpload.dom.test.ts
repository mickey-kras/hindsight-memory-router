// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminTokens } from "../../src/lib/api";
import { ApiError } from "../../src/lib/http";
import { encodeUploadHeader, intakeUploadPath, sha256Hex, type Shelves } from "../../src/lib/intake";

vi.mock("../../src/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/api")>()),
  uploadIntakeFile: vi.fn(),
  editIntakeDocument: vi.fn(),
}));

const api = await import("../../src/lib/api");
const { UploadDialog } = await import("../../src/components/IntakeUpload");

const TOKENS: AdminTokens = { read: "r", review: "rv", cleanup: "" };
const handlers = { onClose: vi.fn(), onStart: vi.fn(), onError: vi.fn(), onUploaded: vi.fn(), onChanged: vi.fn() };
const BOOK = new File(["book"], "guide.epub");
const NOTES = new File(["notes"], "<b>notes</b>.txt");

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.uploadIntakeFile).mockResolvedValue({ document_id: "upload:books:aa", status: "received" });
});
afterEach(cleanup);

function renderSection(sources: readonly string[] = ["books"], shelves: Shelves = {}) {
  return render(createElement(UploadDialog, { session: TOKENS, sources, shelves, ...handlers }));
}

function choose(files: File[]) {
  fireEvent.change(screen.getByTestId("intake-upload-files"), { target: { files } });
}

const names = () => [...screen.getByTestId("intake-upload-list").querySelectorAll("li")].map((row) => row.textContent);

describe("UploadDialog", () => {
  it("puts each uploaded file on the selected shelf, and tells when that fails", async () => {
    renderSection(["library"], { library: ["technology", "game-dev"] });
    fireEvent.change(screen.getByTestId("intake-upload-shelf"), { target: { value: "game-dev" } });
    choose([BOOK, NOTES]);
    vi.mocked(api.editIntakeDocument).mockResolvedValueOnce({ shelf: "game-dev" }).mockRejectedValueOnce(new TypeError("x"));
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    await waitFor(() => expect(api.editIntakeDocument).toHaveBeenCalledTimes(2));
    expect(api.editIntakeDocument).toHaveBeenCalledWith(TOKENS, "upload:books:aa", { shelf: "game-dev" });
    const results = await screen.findByTestId("intake-upload-results");
    await waitFor(() => expect(results.textContent).toContain("<b>notes</b>.txt: uploaded, but not put on the shelf"));
  });

  it("leaves the shelf to the router by default, and closes", async () => {
    renderSection(["library"], { library: ["technology"] });
    choose([BOOK]);
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    await waitFor(() => expect(handlers.onUploaded).toHaveBeenCalled());
    expect(api.editIntakeDocument).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("intake-upload-close"));
    expect(handlers.onClose).toHaveBeenCalledOnce();
  });

  it("opens the file picker, and adds, removes and clears files", () => {
    const click = vi.spyOn(HTMLInputElement.prototype, "click").mockImplementation(() => undefined);
    renderSection();
    fireEvent.click(screen.getByTestId("intake-upload-select"));
    expect(click).toHaveBeenCalledOnce();
    expect(screen.queryByTestId("intake-upload-send")).toBeNull();
    choose([BOOK]);
    expect(screen.getByTestId("intake-upload-send").textContent).toBe("Upload 1 file");
    // The same file stays in the list once.
    choose([BOOK, NOTES]);
    expect(names()).toEqual(["guide.epub4 B", "<b>notes</b>.txt5 B"]);
    expect(screen.getByTestId("intake-upload-send").textContent).toBe("Upload 2 files");
    fireEvent.click(screen.getByLabelText("Remove guide.epub"));
    expect(names()).toEqual(["<b>notes</b>.txt5 B"]);
    fireEvent.click(screen.getByTestId("intake-upload-clear"));
    expect(screen.getByTestId("intake-upload-select")).toBeTruthy();
    click.mockRestore();
  });

  it("takes dropped files and refuses other file types", () => {
    renderSection();
    fireEvent.drop(screen.getByTestId("intake-upload-form"), { dataTransfer: { files: [BOOK, new File(["x"], "photo.png")] } });
    expect(names()).toEqual(["guide.epub4 B"]);
    expect(screen.getByTestId("intake-upload-problem").textContent).toBe("Only EPUB, PDF, TXT and MD files can be uploaded.");
  });

  it("sends one file with its title and metadata to the only source", async () => {
    renderSection();
    expect(screen.queryByTestId("intake-upload-source-books")).toBeNull();
    choose([BOOK]);
    fireEvent.change(screen.getByTestId("intake-upload-title"), { target: { value: " A Field Guide " } });
    fireEvent.change(screen.getByTestId("intake-upload-author"), { target: { value: "Ann Writer" } });
    fireEvent.change(screen.getByTestId("intake-upload-isbn"), { target: { value: "978-0-00-000000-2" } });
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    await waitFor(() => expect(handlers.onUploaded).toHaveBeenCalled());
    expect(api.uploadIntakeFile).toHaveBeenCalledWith(TOKENS, "books", BOOK, {
      title: "A Field Guide",
      metadata: { author: "Ann Writer", isbn: "978-0-00-000000-2" },
    });
    expect(handlers.onChanged).toHaveBeenCalled();
    expect(screen.getByTestId("intake-upload-results").textContent).toBe("guide.epub: uploaded");
    // The form is ready for the next files.
    expect(screen.getByTestId("intake-upload-select")).toBeTruthy();
  });

  it("needs a destination, then sends several files one at a time with each result in plain words", async () => {
    vi.mocked(api.uploadIntakeFile)
      .mockRejectedValueOnce(new ApiError(409, "intake_duplicate", "this content was already uploaded"))
      .mockRejectedValueOnce(new ApiError(400, "invalid_request", "the file is empty"))
      .mockRejectedValueOnce(new TypeError("x"));
    renderSection(["library", "team-docs"]);
    expect(screen.getByTestId("intake-upload").textContent).toContain("LibraryBooks and manuals");
    expect(screen.getByTestId("intake-upload").textContent).toContain("Team docs");
    const last = new File(["last"], "last.md");
    choose([BOOK, NOTES, last]);
    expect(screen.queryByTestId("intake-upload-title")).toBeNull();
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    expect(screen.getByTestId("intake-upload-problem").textContent).toBe("Choose where the files should go first.");
    expect(api.uploadIntakeFile).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("intake-upload-source-team-docs"));
    expect(screen.getByTestId("intake-upload-problem").textContent).toBe("");
    fireEvent.submit(screen.getByTestId("intake-upload-form"));
    await waitFor(() => expect(api.uploadIntakeFile).toHaveBeenCalledTimes(3));
    expect(api.uploadIntakeFile).toHaveBeenNthCalledWith(2, TOKENS, "team-docs", NOTES, {});
    const results = await screen.findByTestId("intake-upload-results");
    await waitFor(() => expect(results.querySelectorAll("li")).toHaveLength(3));
    expect(results.textContent).toContain("guide.epub: duplicate: the source already has this file");
    expect(results.textContent).toContain("<b>notes</b>.txt: the file is empty");
    expect(results.textContent).toContain("last.md: not sent");
    expect(document.querySelector("[data-testid=intake-upload] b")).toBeNull();
    // A failure that is not an answer of the router goes to the page also.
    expect(handlers.onError).toHaveBeenCalledTimes(1);
    // Nothing was accepted, so the page does not load the documents again.
    expect(handlers.onUploaded).not.toHaveBeenCalled();
    // The file that the router did not get stays for another try.
    await waitFor(() => expect(names()).toEqual(["last.md4 B"]));
  });

  it("stops at an expired session and keeps the files", async () => {
    const expired = new ApiError(401, "authentication_required", "authentication required");
    vi.mocked(api.uploadIntakeFile).mockRejectedValue(expired);
    render(createElement(UploadDialog, { session: "host", sources: ["books"], shelves: {}, ...handlers }));
    choose([BOOK, NOTES]);
    fireEvent.click(screen.getByTestId("intake-upload-send"));
    await waitFor(() => expect(handlers.onError).toHaveBeenCalledWith(expired, "could not upload the file"));
    expect(api.uploadIntakeFile).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(names()).toHaveLength(2));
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
