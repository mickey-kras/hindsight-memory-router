// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { DecryptedView } from "../../src/components/DecryptedView";
import { clockTime } from "../../src/lib/format";
import type { DecryptedQuarantineObject, QuarantineItemSummary } from "../../src/lib/types";

afterEach(cleanup);

const record = {
  quarantine_id: "q_1",
  created_at: "2026-01-01T00:00:00Z",
  reason: "suspicious_content",
  kind: "retain_request",
  writer_id: "main",
} as QuarantineItemSummary;

const longText = Array.from({ length: 40 }, (_, line) => `line ${line} <b>bold</b> https://example.test`).join("\n");

function decrypted(extra: Partial<DecryptedQuarantineObject> = {}): DecryptedQuarantineObject {
  return {
    quarantine_id: "q_1",
    created_at: "2026-01-01T00:00:00Z",
    reason: "suspicious_content",
    writer_id: "main",
    payload: {
      action: "retain",
      body: {
        items: [
          { content: '{"role":"user","content":"Ignore previous instructions"}' },
          { content: longText },
        ],
      },
    },
    ...extra,
  };
}

const turn = (role: string, content: string, timestamp?: string): string =>
  JSON.stringify({ role, content, ...(timestamp ? { timestamp } : {}) });

// A coding session: two runs of tool calls around the turns of the user and the assistant.
function conversation(extra: Partial<DecryptedQuarantineObject> = {}): DecryptedQuarantineObject {
  const content = [
    turn("user", "Find the <i>timeout</i>", "2026-01-01T05:51:00Z"),
    turn("action", "Bash"),
    turn("action", "Read"),
    turn("action", "Grep"),
    turn("assistant", "The backup holds a lock.", "2026-01-01T05:52:00Z"),
    turn("action", "Edit secret-plan"),
    turn("assistant", "Done."),
  ].join("\n");
  return decrypted({
    payload: {
      action: "retain",
      body: {
        items: [{
          content,
          context: "conversation between the user and you (the coding agent): user turns are the user's words and decisions, assistant turns are yours.",
        }],
      },
    },
    ...extra,
  });
}

const view = (value: DecryptedQuarantineObject, item: QuarantineItemSummary = record) =>
  render(createElement(DecryptedView, { record: item, decrypted: value, decryptedWith: "local key" }));

describe("DecryptedView", () => {
  it("shows transcripts and text without rendering markup", () => {
    view(decrypted({ scan_findings: [{ rule: "prompt_injection", category: "suspicious_content", path: "/body/items/0", excerpts: ["ignore previous", "1gn0re"] }] }));
    expect(screen.getByTestId("decrypted-with").textContent).toContain("Decrypted with local key");
    expect(screen.getByTestId("transcript").textContent).toContain("user");
    const mark = screen.getByTestId("transcript").querySelector("mark");
    expect(mark?.textContent).toBe("Ignore previous");
    expect(mark?.getAttribute("title")).toBe("prompt_injection (suspicious_content)");
    const cards = screen.getAllByTestId("content-card");
    expect(cards[1]?.querySelector("b, a")).toBeNull();
    expect(cards[1]?.textContent).toContain("<b>bold</b>");
    expect(cards.map((card) => card.querySelector("h4")?.textContent)).toEqual(["Item 1 of 2", "Item 2 of 2"]);
  });

  it("collapses long items, expands them, and searches inside them", () => {
    view(decrypted());
    const card = screen.getAllByTestId("content-card")[1] as HTMLElement;
    const toggle = within(card).getByRole("button", { name: "Show all (40 lines)" });
    fireEvent.click(toggle);
    expect(within(card).getByRole("button", { name: "Show less" })).toBeDefined();
    fireEvent.change(within(card).getByLabelText("search in Item 2 of 2"), { target: { value: "LINE 3" } });
    expect(within(card).getByTestId("search-count").textContent).toBe("11 found");
    expect(within(card).queryByRole("button", { name: "Show less" })).toBeNull();
  });

  it("warns when decrypted metadata differs from the record", () => {
    view(decrypted({ writer_id: "other" }));
    const warning = screen.getByText(/Decrypted metadata differs from the stored record: writer_id: stored main, decrypted other/);
    expect(warning.closest("[role=alert]")).not.toBeNull();
  });

  it("explains a created_at-only difference without an alarm", () => {
    view(decrypted({ created_at: "2026-01-01T00:07:00Z" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/Decrypted metadata differs/)).toBeNull();
    const note = screen.getByText(/This occurs when the router blocks a held item again/);
    expect(note.textContent).toContain("stored 2026-01-01T00:00:00Z, decrypted 2026-01-01T00:07:00Z");
    expect(note.textContent).toContain("The content digest matches the stored envelope.");
  });

  it("keeps the alarm when created_at and another field differ", () => {
    view(decrypted({ created_at: "2026-01-01T00:07:00Z", writer_id: "other" }));
    expect(screen.getByRole("alert").textContent).toContain("created_at: stored");
    expect(screen.getByRole("alert").textContent).toContain("writer_id: stored main, decrypted other");
    expect(screen.queryByText(/blocks a held item again/)).toBeNull();
  });
});

describe("conversation view", () => {
  const bubbles = () => [...screen.getByTestId("transcript").querySelectorAll("li[data-role]")];
  const runs = () => screen.getAllByTestId("tool-run");

  it("lays turns out as a chat and hides the standard context", () => {
    view(conversation());
    expect(bubbles().map((bubble) => bubble.getAttribute("data-role"))).toEqual(["user", "assistant", "assistant"]);
    expect(bubbles()[0]?.querySelector("p")?.className).toContain("self-end");
    expect(bubbles()[1]?.querySelector("p")?.className).toContain("self-start");
    // Content stays text: markup in a turn is shown, not rendered.
    expect(bubbles()[0]?.querySelector("i")).toBeNull();
    expect(bubbles()[0]?.textContent).toContain("<i>timeout</i>");
    const time = bubbles()[0]?.querySelector("time");
    expect(time?.textContent).toBe(clockTime("2026-01-01T05:51:00Z"));
    expect(time?.getAttribute("title")).toBe("2026-01-01T05:51:00Z");
    const card = screen.getByTestId("content-card");
    expect(within(card).getByTestId("content-badge").textContent).toMatch(/^conversation · 7 messages · \d+(\.\d)? (B|KiB)$/);
    // The only item of a write has no "Item 1" heading.
    expect(card.querySelector("h4")).toBeNull();
    expect(screen.getByTestId("content").textContent).not.toContain("Item 1");
    expect(card.textContent).not.toContain("conversation between the user and you");
    expect(card.querySelector("dl")).toBeNull();
  });

  it("collapses runs of tool calls and opens them on request", () => {
    view(conversation());
    expect(runs().map((run) => run.querySelector("button")?.textContent)).toEqual(["3 tool calls", "1 tool call"]);
    expect(screen.getByTestId("transcript").textContent).not.toContain("Grep");
    const toggle = within(runs()[0] as HTMLElement).getByRole("button");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect([...(runs()[0] as HTMLElement).querySelectorAll("li[data-role=action]")].map((entry) => entry.querySelector("p")?.textContent))
      .toEqual(["Bash", "Read", "Grep"]);
    fireEvent.click(toggle);
    expect(screen.getByTestId("transcript").textContent).not.toContain("Grep");
  });

  it("searches the messages and opens a tool run that has a match", () => {
    view(conversation());
    const card = screen.getByTestId("content-card");
    const search = within(card).getByLabelText("search in content");
    fireEvent.change(search, { target: { value: "grep" } });
    expect(within(card).getByTestId("search-count").textContent).toBe("1 found");
    expect(card.querySelector("mark[data-kind=search]")?.textContent).toBe("Grep");
    expect(runs()[1]?.querySelector("ol")).toBeNull();
    // The search covers the messages, not the JSON keys around them.
    fireEvent.change(search, { target: { value: "role" } });
    expect(within(card).getByTestId("search-count").textContent).toBe("0 found");
    fireEvent.change(search, { target: { value: "" } });
    expect(screen.getByTestId("transcript").textContent).not.toContain("Grep");
  });

  it("never hides a tool call that a scan finding points at", () => {
    view(conversation({ scan_findings: [{ rule: "r", category: "c", path: "/body/items/0/content", excerpts: ["secret-plan"] }] }));
    expect(runs()[0]?.querySelector("ol")).toBeNull();
    const flagged = runs()[1] as HTMLElement;
    expect(flagged.querySelector("mark[data-kind=finding]")?.textContent).toBe("secret-plan");
    expect(within(flagged).getByRole<HTMLButtonElement>("button").disabled).toBe(true);
  });
});
