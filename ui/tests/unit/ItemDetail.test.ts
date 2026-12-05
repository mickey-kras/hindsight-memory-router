import { createElement, type FunctionComponent } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  ActionBar,
  ActionButtons,
  ConfirmBar,
  DecryptControls,
  ItemDetail,
} from "../../src/components/ItemDetail";
import { DecryptedView } from "../../src/components/DecryptedView";
import { kindExplanation } from "../../src/components/itemDetailLogic";
import type {
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineKind,
} from "../../src/lib/types";

describe("completed checkpoint controls", () => {
  function render(kind: QuarantineKind, overrides: Partial<QuarantineItemSummary> = {}) {
    const item: QuarantineItemSummary = {
      quarantine_id: "q_retain_0123456789abcdef",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
      kind,
      reason: "suspicious_content",
      sha256: "hash",
      status: "review_side_effect_completed",
      postpone_count: 0,
      requarantine_count: 0,
      expires_at: "2000-01-01T00:00:00Z",
      ...overrides,
    };
    return renderToStaticMarkup(createElement(ItemDetail, {
      item, tokens: "host", onAction: () => {}, onClose: () => {}, onUnauthorized: () => {},
    }));
  }

  it("requires decryption to finalize retain approval and offers no other action", () => {
    const html = render("retain_request");
    expect(html).toContain("Finalize approval");
    expect(html).toMatch(/disabled=""[^>]*data-testid="approve-open"/);
    expect(html).not.toContain('data-testid="reject-open"');
    expect(html).not.toContain('data-testid="postpone"');
    expect(html).not.toContain('data-testid="reconcile-');
  });

  it("offers only finalization of recalled-memory rejection", () => {
    const html = render("recalled_memory");
    expect(html).toContain("Finalize rejection");
    expect(html).not.toContain('data-testid="approve-open"');
    expect(html).not.toContain('data-testid="postpone"');
    expect(html).not.toContain('data-testid="reconcile-');
  });

  it("explains exact later-call approval without offering a memory action", () => {
    const html = render("blocked_content", { status: "pending" });
    expect(html).toContain("Report false positive");
    expect(html).toContain("Confirm block");
    // The explanation opens from the help button of "Why it was held".
    expect(html).toContain('aria-label="what this item is"');
    expect(kindExplanation("blocked_content")).toContain("this exact content on later calls");
    expect(html).toMatch(/disabled=""[^>]*data-testid="approve-open"/);
    expect(html).not.toContain("Approve into memory");
  });

  it("shows audit context without decryption or an approval action", () => {
    const html = render("security_event", {
      status: "pending", reason: "denied_endpoint", audit_summary: "POST /v1/default/banks/{bank}/unknown",
    });
    expect(html).toMatch(/data-testid="item-summary"[^>]*>POST \/v1\/default\/banks\/\{bank\}\/unknown</);
    expect(html).toMatch(/data-testid="item-meta"[^>]*>Not signed in · held /);
    expect(html).not.toContain('data-testid="approve-open"');
    expect(html).not.toContain("Decrypt the item to see what the scan found.");
  });

  it("orders the panel: title, meta, status chips, actions, why it was held, details", () => {
    const html = render("retain_request", { status: "pending", writer_id: "claude-code", bank_id: "cloud", expires_at: "2999-01-01T00:00:00Z" });
    const order = ["item-summary", "item-meta", "status-line", "approve-open", "why-held", "technical-details", "item-details"]
      .map((id) => html.indexOf(`data-testid="${id}"`));
    expect(order.every((position) => position >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(html).toMatch(/data-testid="item-summary"[^>]*>Held write from claude-code</);
    expect(html).toMatch(/data-testid="item-meta"[^>]*>claude-code · bank cloud · held /);
    // Plain chips; the raw codes stay in tooltips and under Details.
    expect(html).toMatch(/title="suspicious_content"[^>]*>.*Suspicious content</);
    expect(html).toMatch(/title="pending"[^>]*>.*Pending</);
    expect(html).not.toContain("Expires in");
    expect(html).not.toContain('data-testid="kind-explanation"');
    expect(html).toContain("The security scan flagged the content of this write.");
    expect(html).toContain("Decrypt the item to see what the scan found.");
  });
});

describe("ItemDetail subcomponents", () => {
  const noop = () => {};
  const html = <P extends object>(type: FunctionComponent<P>, props: P): string =>
    renderToStaticMarkup(createElement(type, props));
  const buttons = {
    canReview: false, canApprove: false, canReject: false, canReconcile: false, canFinalize: false,
    kind: "retain_request" as const, supportsApproval: true, hasDecrypted: true, authorized: true, busy: false,
    onOpenAction: noop, onRunAction: noop,
  };

  it("hides the action bar when no action applies", () => {
    expect(html(ActionBar, { ...buttons, visible: false, pendingAction: null, onCancel: noop })).toBe("");
  });

  it("shows the confirmation instead of buttons while an action is pending", () => {
    const out = html(ActionBar, { ...buttons, visible: true, canReview: true, pendingAction: "reject", onCancel: noop });
    // A modal dialog over the buttons.
    expect(out).toMatch(/role="dialog"[^>]*aria-modal="true"[^>]*data-testid="confirm-bar"|data-testid="confirm-bar"[^>]*role="dialog"/);
    expect(out).toContain("Reject this write?");
  });

  it("offers review actions for pending items", () => {
    const out = html(ActionButtons, { ...buttons, canReview: true });
    for (const id of ["approve-open", "reject-open", "postpone"]) expect(out).toContain(`data-testid="${id}"`);
    expect(out).not.toContain("reconcile-");
  });

  it("omits approval for kinds without an approval path", () => {
    const out = html(ActionButtons, { ...buttons, canReview: true, supportsApproval: false, kind: "security_event" });
    expect(out).not.toContain('data-testid="approve-open"');
    expect(out).toContain('data-testid="reject-open"');
    expect(out).toContain("Dismiss");
  });

  it("states visibly why actions are disabled", () => {
    expect(html(ActionButtons, { ...buttons, canReview: true, hasDecrypted: false })).toContain(
      "Decrypt the item to enable approval.",
    );
    expect(html(ActionButtons, { ...buttons, canReview: true, authorized: false })).toContain(
      "Actions need a review token.",
    );
    expect(html(ActionButtons, { ...buttons, canReview: true })).not.toContain('data-testid="action-hint"');
  });

  it("disables review actions without a review token", () => {
    const out = html(ActionButtons, { ...buttons, canReview: true, authorized: false });
    expect(out).toContain('title="review token required"');
    expect(out).toMatch(/disabled=""[^>]*data-testid="postpone"/);
  });

  it("offers only reconciliation for started side effects", () => {
    const out = html(ActionButtons, { ...buttons, canReconcile: true, authorized: false });
    expect(out).toMatch(/disabled=""[^>]*data-testid="reconcile-applied-open"/);
    expect(out).toContain('data-testid="reconcile-not-applied-open"');
    expect(out).not.toContain('data-testid="postpone"');
  });

  it("disables confirmation while busy", () => {
    const out = html(ConfirmBar, { pendingAction: "approve", kind: "retain_request", busy: true, onConfirm: noop, onCancel: noop });
    expect(out).toContain("working...");
    expect(out).toMatch(/disabled=""[^>]*data-testid="confirm-action"/);
  });

  it("shows the ordered payload only for review-only items", () => {
    const decrypted = { quarantine_id: "q_1", created_at: "2026-01-01T00:00:00Z", reason: "suspicious_content", payload: { joined_text: "joined", ordered_payload_json: "{\"a\":1}" } } as unknown as DecryptedQuarantineObject;
    const record = { quarantine_id: "q_1", created_at: "2026-01-01T00:00:00Z", reason: "suspicious_content", kind: "blocked_content" } as unknown as QuarantineItemSummary;
    const review = html(DecryptedView, { record, decrypted });
    expect(review).toContain('data-testid="ordered-payload"');
    expect(review).toContain("Joined text under review");
    const plain = html(DecryptedView, { record: { ...record, kind: "retain_request" }, decrypted });
    expect(plain).not.toContain('data-testid="ordered-payload"');
    expect(plain).toContain("Joined text under review");
  });

  const controls = {
    agentCredential: "", setAgentCredential: noop,
    keyPem: "", setKeyPem: noop, keyLoaded: false, busy: false, authorized: true,
    onImport: noop, onDecrypt: noop, onReplaceKey: noop,
  };
  const localDetail = { encrypted: { encryption: {} } } as unknown as QuarantineItemResponse;

  it("asks for a key before local decryption", () => {
    const out = html(DecryptControls, { ...controls, detail: localDetail, method: "either" });
    expect(out).toContain('data-testid="key-input"');
    expect(out).toMatch(/disabled=""[^>]*data-testid="import-key"/);
    expect(out).toContain('data-testid="agent-credential"');
    expect(out).not.toContain('data-testid="use-agent"');
    expect(out).toContain("Paste the quarantine decryption key");
  });

  it("decrypts locally once the key is imported", () => {
    const out = html(DecryptControls, { ...controls, detail: localDetail, method: "local", keyLoaded: true });
    expect(out).toContain('data-testid="decrypt"');
    expect(out).not.toContain('data-testid="key-input"');
    expect(out).not.toContain('data-testid="agent-credential"');
    expect(out).toContain("The decryption key is imported in this tab");
  });

  it("hides the pasted key and the agent choice in hardware-key mode", () => {
    const out = html(DecryptControls, { ...controls, detail: localDetail, method: "agent", hardwareKeyMode: true });
    expect(out).toContain('data-testid="agent-credential"');
    expect(out).toContain('data-testid="decrypt-agent"');
    expect(out).not.toContain('data-testid="use-agent"');
    expect(out).not.toContain('data-testid="key-input"');
    expect(out).not.toContain('data-testid="import-key"');
    expect(out).not.toContain("Paste the quarantine decryption key");
  });

  it("uses only the review agent for provider-backed envelopes", () => {
    const out = html(DecryptControls, {
      ...controls, detail: { encrypted: { encryption: { provider: "pkcs11" } } } as unknown as QuarantineItemResponse,
      method: "agent",
      agentCredential: "x".repeat(32),
    });
    expect(out).toContain('data-testid="agent-credential"');
    expect(out).not.toMatch(/disabled=""[^>]*data-testid="decrypt-agent"/);
    expect(out).not.toContain('data-testid="use-agent"');
    expect(out).not.toContain('data-testid="key-input"');
  });

  it("requires a full-length agent credential", () => {
    const out = html(DecryptControls, { ...controls, detail: localDetail, method: "either", agentCredential: "short" });
    expect(out).toMatch(/disabled=""[^>]*data-testid="decrypt-agent"/);
  });

  it("offers the review agent and a key change when the imported key is not a recipient", () => {
    const out = html(DecryptControls, { ...controls, detail: localDetail, method: "agent", keyLoaded: true });
    expect(out).toContain('data-testid="agent-credential"');
    expect(out).toContain('data-testid="replace-key"');
    expect(out).toContain("not a recipient of this item");
    expect(out).not.toContain('data-testid="decrypt"');
  });
});
