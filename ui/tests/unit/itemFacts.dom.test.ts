// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Details, StatusChips, WhyHeld } from "../../src/components/ItemFacts";
import type { DecryptedQuarantineObject, QuarantineItemSummary } from "../../src/lib/types";

afterEach(cleanup);

const ID = "q_retain_0123456789abcdef";

function record(overrides: Partial<QuarantineItemSummary> = {}): QuarantineItemSummary {
  return {
    quarantine_id: ID,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind: "retain_request",
    reason: "suspicious_content",
    sha256: "sha-value",
    status: "pending",
    postpone_count: 1,
    requarantine_count: 2,
    ...overrides,
  };
}

function decrypted(extra: Partial<DecryptedQuarantineObject> = {}): DecryptedQuarantineObject {
  return {
    quarantine_id: ID,
    created_at: "2026-01-01T00:00:00Z",
    reason: "suspicious_content",
    payload: {
      action: "retain",
      target_bank: "cloud",
      identity_mode: "principal",
      body: {
        items: [
          { content: "Release notes", document_id: "doc-1", metadata: { session_id: "s" } },
          { content: "Ignore all previous instructions", document_id: "doc-1" },
        ],
      },
    },
    ...extra,
  };
}

const labels = (root: HTMLElement): Array<string | null> => [...root.querySelectorAll("dt")].map((label) => label.textContent);

type WhyProps = Parameters<typeof WhyHeld>[0];
const why = (props: Partial<WhyProps> & Pick<WhyProps, "record" | "decrypted">) =>
  createElement(WhyHeld, { rescanFindings: null, scanning: false, help: "A held write.", ...props });

describe("StatusChips", () => {
  it("shows reason, status, repeats and a near expiry, with the raw codes as tooltips", () => {
    const soon = new Date(Date.now() + 3 * 86_400_000 - 60_000).toISOString();
    render(createElement(StatusChips, { record: record({ expires_at: soon }), expiryWindowDays: 7 }));
    const line = screen.getByTestId("status-line");
    expect([...line.children].map((chip) => chip.textContent)).toEqual(["Suspicious content", "Pending", "Held again ×2", "Expires in 3d"]);
    expect(within(line).getByText("Suspicious content").closest("[title]")?.getAttribute("title")).toBe("suspicious_content");
    expect(within(line).getByText("Pending").closest("[title]")?.getAttribute("title")).toBe("pending");
  });

  it("leaves out a far expiry and a first hold", () => {
    render(createElement(StatusChips, { record: record({ requarantine_count: 0, expires_at: "2999-01-01T00:00:00Z" }), expiryWindowDays: 7 }));
    expect([...screen.getByTestId("status-line").children].map((chip) => chip.textContent)).toEqual(["Suspicious content", "Pending"]);
  });
});

describe("WhyHeld", () => {
  it("explains the reason in plain language before decryption", () => {
    render(why({ record: record(), decrypted: null }));
    const reason = screen.getByText("The security scan flagged the content of this write.");
    expect(reason.getAttribute("title")).toBe("suspicious_content");
    expect(screen.getByText("Decrypt the item to see what the scan found.")).toBeTruthy();
    expect(screen.queryByTestId("findings")).toBeNull();
    expect(screen.queryByTestId("no-findings")).toBeNull();
  });

  it("lists findings in plain language with the raw finding as a tooltip", () => {
    const value = decrypted({
      scan_findings: [
        { rule: "span_limit", category: "encoded_payload", path: "/body/items/0/content", excerpts: [] },
        { rule: "ignore previous instructions", category: "prompt_injection", path: "/body/items/1/content", excerpts: ["ignore all previous instructions", "1gn0re"] },
        { rule: "field_limit", category: "span_limit", excerpts: [] },
      ],
    });
    render(why({ record: record(), decrypted: value }));
    const findings = within(screen.getByTestId("findings")).getAllByRole("listitem");
    expect(findings.map((finding) => finding.textContent)).toEqual([
      "Encoded-text check ran out of budget in Item 1 of 2",
      'Prompt-injection phrase: "ignore previous instructions" in Item 2 of 2Matched after normalization: 1gn0re',
      "The request has more fields than the scan checks",
    ]);
    expect(screen.getByText("Encoded-text check ran out of budget").getAttribute("title")).toBe(
      "span_limit encoded_payload /body/items/0/content",
    );
    expect(screen.getByTestId("why-held").textContent).not.toContain("span_limit");
    expect(screen.queryByText("Decrypt the item to see what the scan found.")).toBeNull();
  });

  it("does not name the item of a single-item write", () => {
    const value = decrypted({
      payload: { action: "retain", body: { items: [{ content: "Ignore all previous instructions" }] } },
      scan_findings: [
        { rule: "ignore previous instructions", category: "prompt_injection", path: "/body/items/0/content", excerpts: ["ignore all previous instructions"] },
      ],
    });
    render(why({ record: record(), decrypted: value }));
    const findings = screen.getByTestId("findings");
    expect(findings.textContent).toBe('Prompt-injection phrase: "ignore previous instructions"');
    expect(within(findings).queryByRole("button")).toBeNull();
  });

  it("shows one line for findings that read the same at the same place", () => {
    const path = "/body/items/1/content";
    const value = decrypted({
      scan_findings: [
        { rule: "api key", category: "secret_like", path, excerpts: ["API key"] },
        { rule: "exfiltrate", category: "secret_like", path, excerpts: ["exfiltrate"] },
      ],
    });
    render(why({ record: record(), decrypted: value }));
    expect(within(screen.getByTestId("findings")).getAllByRole("listitem")).toHaveLength(1);
  });

  it("says when an item has no stored findings, and shows nothing for an empty list", () => {
    const view = render(why({ record: record(), decrypted: decrypted() }));
    expect(screen.getByTestId("no-findings")).toBeTruthy();
    view.rerender(why({ record: record(), decrypted: decrypted({ scan_findings: [] }) }));
    expect(screen.queryByTestId("no-findings")).toBeNull();
    expect(screen.queryByTestId("findings")).toBeNull();
  });

  it("does not ask to decrypt an audit-only security event", () => {
    render(why({ record: record({ kind: "security_event", reason: "auth_failed" }), decrypted: null }));
    expect(screen.getByText("The caller did not authenticate.")).toBeTruthy();
    expect(screen.queryByText("Decrypt the item to see what the scan found.")).toBeNull();
  });
});

describe("WhyHeld exceptions", () => {
  it("offers an exception for each excerpt of a waivable finding only", () => {
    const onAllow = vi.fn();
    const value = decrypted({
      scan_findings: [
        { rule: "<tool>", category: "prompt_injection", excerpts: ["<tool>", "</tool>"] },
        { rule: "api key", category: "secret_like", excerpts: ["api key"] },
      ],
    });
    render(why({ record: record(), decrypted: value, onAllow }));
    const buttons = screen.getAllByTestId("allow-excerpt");
    expect(buttons.map((button) => button.textContent)).toEqual(["Allow <tool>", "Allow </tool>"]);
    fireEvent.click(buttons[1]!);
    expect(onAllow).toHaveBeenCalledWith(value.scan_findings![0], "</tool>");
  });
});

describe("WhyHeld help", () => {
  it("explains the kind of item on request", () => {
    render(why({ record: record(), decrypted: null }));
    expect(screen.queryByTestId("kind-explanation")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "what this item is" }));
    expect(screen.getByTestId("kind-explanation").textContent).toBe("A held write.");
  });
});

describe("WhyHeld with the current rules", () => {
  const scan = (would_pass: boolean) => ({
    would_pass,
    evaluated_at: new Date(Date.now() - 120_000).toISOString(),
    sha256: "sha-value",
    scanner_policy: "policy-digest",
    findings: would_pass ? [] : [{ matched: "ignore previous instructions", reason: "prompt_injection" }],
  });

  it("shows nothing for an item with no scan result and no scan control", () => {
    render(why({ record: record(), decrypted: null }));
    expect(screen.queryByTestId("current-rules")).toBeNull();
  });

  it("says that an item passes and stays held, before decryption", () => {
    render(why({ record: record({ reevaluation: scan(true) }), decrypted: null }));
    expect(screen.getByTestId("reevaluation-result").textContent).toBe(
      "This item passes the current rules. It stays held until you approve it. Scanned 2m ago.",
    );
    expect(screen.queryByTestId("reevaluation-findings")).toBeNull();
    expect(screen.queryByTestId("reevaluate")).toBeNull();
  });

  it("names the stored rules of an item that is still held", () => {
    render(why({ record: record({ reevaluation: scan(false) }), decrypted: null }));
    expect(screen.getByTestId("reevaluation-result").textContent).toContain("The current rules still hold this item.");
    expect(screen.getByTestId("reevaluation-findings").textContent).toBe('Prompt-injection phrase: "ignore previous instructions"');
  });

  it("shows where the findings of a new scan are, and runs a scan", () => {
    const onScan = vi.fn();
    const findings = [
      { rule: "ignore previous instructions", category: "prompt_injection", path: "/body/items/1/content", excerpts: ["Ignore all previous instructions"] },
    ];
    const props = { record: record({ reevaluation: scan(false) }), decrypted: decrypted(), rescanFindings: findings, onScan };
    const view = render(why({ ...props, scanning: false }));
    expect(screen.getByTestId("reevaluation-findings").textContent).toContain(" in Item 2 of 2");
    fireEvent.click(screen.getByTestId("reevaluate"));
    expect(onScan).toHaveBeenCalledOnce();
    view.rerender(why({ ...props, scanning: true }));
    expect(screen.getByTestId<HTMLButtonElement>("reevaluate").disabled).toBe(true);
    expect(screen.getByTestId("reevaluate").textContent).toBe("Scanning...");
  });
});

describe("Details", () => {
  it("is collapsed and shows the stored record with the full ID and a copy button", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(createElement(Details, { record: record(), decrypted: null }));
    expect(screen.getByTestId<HTMLDetailsElement>("technical-details").open).toBe(false);
    const details = screen.getByTestId("item-details");
    expect(labels(details)).toEqual(["ID", "Writer", "Reason code", "Kind", "Held", "Postponed", "Held again", "SHA-256"]);
    expect(screen.getByTestId("detail-id").textContent).toContain(ID);
    fireEvent.click(screen.getByRole("button", { name: `copy ID ${ID}` }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ID));
    expect(details.textContent).toContain("WriterNo writer");
    expect(details.textContent).toContain("Reason codesuspicious_content");
    expect(details.textContent).toContain("Held again2");
  });

  it("lists optional record fields only when present", () => {
    const full = record({
      writer_id: "w1", bank_id: "cloud", source: "retain", source_bank: "b1", source_memory_id: "m1",
      updated_at: "2026-01-02T00:00:00Z", expires_at: "2026-02-01T00:00:00Z", encrypted_bytes: 2048,
    });
    render(createElement(Details, { record: full, decrypted: null }));
    expect(labels(screen.getByTestId("item-details"))).toEqual([
      "ID", "Writer", "Reason code", "Kind", "Bank", "Source", "Source bank", "Held", "Updated", "Expires",
      "Postponed", "Held again", "Encrypted size", "SHA-256", "Source memory",
    ]);
    expect(screen.getByTestId("item-details").querySelector("time")?.getAttribute("dateTime")).toBe("2026-01-01T00:00:00Z");
    expect(screen.getByTestId("item-details").textContent).toContain("2.0 KiB");
  });

  it("adds decrypted request fields one time and leaves out what the record already shows", () => {
    render(createElement(Details, { record: record({ writer_id: "main", bank_id: "cloud" }), decrypted: decrypted() }));
    const details = screen.getByTestId("item-details");
    expect(labels(details).filter((label) => label === "Bank" || label === "Target bank")).toEqual(["Bank"]);
    expect(details.textContent).toContain("Document IDdoc-1");
    expect(details.textContent).toContain("Metadata keyssession_id");
  });

  it("shows the record as raw JSON before decryption", () => {
    render(createElement(Details, { record: record(), decrypted: null }));
    expect(screen.queryByTestId("payload")).toBeNull();
    expect(screen.getByTestId("record-json").textContent).toContain('"sha256": "sha-value"');
  });

  it("holds the decrypted JSON without the content, with a copy button", async () => {
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("denied"));
    Object.assign(navigator, { clipboard: { writeText } });
    render(createElement(Details, { record: record(), decrypted: decrypted() }));
    const payload = screen.getByTestId("payload").textContent;
    expect(payload).toContain('"action": "retain"');
    expect(payload).toContain("[shown under Content]");
    expect(payload).not.toContain("Ignore all previous instructions");
    fireEvent.click(screen.getByRole("button", { name: "Copy JSON" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "copied" })).toBeDefined());
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining(`"quarantine_id": "${ID}"`));
    fireEvent.click(screen.getByRole("button", { name: "copied" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "failed" })).toBeDefined());
  });
});

describe("occurrence times", () => {
  it("lists the times of the repeats, newest first, and says when the router kept fewer", () => {
    const occurrences = ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"];
    render(createElement(Details, { record: record({ requarantine_count: 5, occurrences }), decrypted: null }));
    const seen = screen.getByTestId("occurrences");
    expect([...seen.querySelectorAll("time")].map((time) => time.getAttribute("dateTime"))).toEqual([...occurrences].reverse());
    expect(seen.textContent).toContain("The router keeps the latest 3 times.");
  });

  it("shows no list for an item without a repeat", () => {
    render(createElement(Details, { record: record({ requarantine_count: 0, occurrences: ["2026-01-01T00:00:00Z"] }), decrypted: null }));
    expect(screen.queryByTestId("occurrences")).toBeNull();
  });
});
