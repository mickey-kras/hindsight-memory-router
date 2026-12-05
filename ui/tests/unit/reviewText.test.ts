import { describe, expect, it } from "vitest";
import { ApiError } from "../../src/lib/http";
import { HardwareKeyError } from "../../src/lib/hardwareKey";
import {
  actionLabel,
  bulkFailureText,
  describeError,
  errorText,
  findingCode,
  findingText,
  reasonText,
  warningLines,
} from "../../src/lib/reviewText";
import { REASONS, type QuarantineWarnings } from "../../src/lib/types";

describe("error text", () => {
  it("replaces a known review code with a plain message and keeps the code", () => {
    expect(errorText("quarantine_review_changed", "quarantine item changed before review could be claimed")).toEqual({
      text: "This item changed since you opened it (it was blocked again). Refresh and retry.",
      code: "quarantine_review_changed",
    });
  });

  it.each([
    "quarantine_hash_mismatch",
    "quarantine_metadata_mismatch",
    "quarantine_already_finalized",
    "quarantine_expired",
    "quarantine_not_found",
    "quarantine_payload_unavailable",
    "quarantine_item_in_review",
    "quarantine_request_in_review",
    "quarantine_cleanup_changed",
    "expected_count_required",
    "postpone_limit_reached",
    "invalid_review_action",
    "recipient_key_mismatch",
    "hardware_key_session_required",
    "hardware_key_step_up_required",
    "hardware_key_challenge_invalid",
    "hardware_key_binding_mismatch",
    "hardware_key_assertion_invalid",
    "hardware_key_session_capacity",
    "hardware_key_cancelled",
    "network_error",
  ])("has a plain message for %s", (code) => {
    const { text, code: raw } = errorText(code, "router message");
    expect(raw).toBe(code);
    expect(text).not.toContain(code);
    expect(text).not.toContain("router message");
    expect(text).toMatch(/^[A-Z].*\.$/);
  });

  it("falls back to the raw code and the router message", () => {
    expect(errorText("writer_not_registered", "register the writer first")).toEqual({
      text: "writer_not_registered: register the writer first",
    });
  });

  it("describes router and security key errors, and uses the fallback for others", () => {
    expect(describeError(new ApiError(409, "quarantine_expired", "expired"), "failed").code).toBe("quarantine_expired");
    expect(describeError(new HardwareKeyError("hardware_key_cancelled", "cancelled"), "failed").text).toBe(
      "The security key prompt was cancelled or timed out.",
    );
    expect(describeError(new ApiError(500, "internal", "boom"), "failed")).toEqual({ text: "internal: boom" });
    expect(describeError(new Error("x"), "failed")).toEqual({ text: "failed" });
  });
});

describe("bulkFailureText", () => {
  it("gives one sentence per reason with the short IDs it applies to", () => {
    const changed = "This item changed since you opened it (it was blocked again). Refresh and retry.";
    expect(bulkFailureText([{ id: "q_security_0123456789abcdef", reason: changed }])).toBe(
      `1 item not changed. ${changed} (security…89abcdef)`,
    );
    expect(
      bulkFailureText([
        { id: "q_a_1", reason: changed },
        { id: "q_a_2", reason: "The request failed." },
        { id: "q_a_3", reason: changed },
      ]),
    ).toBe(`3 items not changed. ${changed} (q_a_1, q_a_3) The request failed. (q_a_2)`);
  });
});

describe("warningLines", () => {
  const quiet = {
    pending_cap_warning_percent: 80,
    principals_near_cap: [],
    expiry_warning_days: 7,
    expiring_items: 0,
    expiring_by_bucket: { write: 0, read: 0, security: 0 },
  };

  it("has no line when the router reports no condition", () => {
    expect(warningLines(quiet, "write")).toEqual([]);
  });

  it("says what happens at the pending limit and at expiry, for one list only", () => {
    const warnings: QuarantineWarnings = {
      ...quiet,
      principals_near_cap: [
        { bucket: "write", principal_id: "claude-code", pending_items: 46, limit: 50, at_cap: false },
        { bucket: "write", unknown_writer: true, pending_items: 10, limit: 10, at_cap: true },
        { bucket: "read", principal_id: "reader", pending_items: 9, limit: 10, at_cap: false },
      ],
      expiring_items: 3,
      expiring_by_bucket: { write: 2, read: 1, security: 0 },
    };
    expect(warningLines(warnings, "write")).toEqual([
      {
        kind: "limit",
        lead: "claude-code is near the limit: 46 of 50 pending.",
        text: "At 50, the router rejects new writes that need a review.",
      },
      {
        kind: "limit",
        lead: "Unknown writers reached the limit: 10 of 10 pending.",
        text: "The router now rejects new writes that need a review. Review items to make room.",
      },
      { kind: "expiry", lead: "2 items expire within 7 days.", text: "The router deletes an expired item without a review." },
    ]);
    expect(warningLines(warnings, "read").map((line) => line.lead)).toEqual([
      "reader is near the limit: 9 of 10 pending.",
      "1 item expires within 7 days.",
    ]);
    expect(warningLines(warnings, "security")).toEqual([]);
  });
});

describe("reason and action text", () => {
  it("explains every reason without its raw code", () => {
    for (const reason of REASONS) {
      expect(reasonText(reason)).toMatch(/^[A-Z].*\.$/);
      expect(reasonText(reason)).not.toContain("_");
    }
  });

  it("shows a product-neutral label for a reason code used as an action", () => {
    expect(actionLabel("suspicious_provider_response")).toBe("suspicious provider response");
    for (const reason of REASONS) expect(actionLabel(reason)).not.toMatch(/openclaw/i);
    // An earlier code has the label of its current code.
    expect(actionLabel("openclaw_suspicious_request")).toBe(actionLabel("suspicious_request"));
    expect(new Set(REASONS.map((reason) => actionLabel(reason))).size).toBe(REASONS.length - 3);
    expect(actionLabel("retain")).toBe("retain");
  });
});

describe("findingText", () => {
  it.each([
    ["span_limit", "encoded_payload", "Encoded-text check ran out of budget"],
    ["unsafe_base64", "encoded_payload", "Encoded text hides flagged content"],
    ["other", "encoded_payload", "Encoded text was flagged"],
    ["time_limit", "span_limit", "The scan ran out of time before it finished"],
    ["field_size_limit", "span_limit", "A field is larger than the scan limit"],
    ["custom_limit", "span_limit", "A scan limit was reached before the scan finished"],
    ["ignore previous instructions", "prompt_injection", 'Prompt-injection phrase: "ignore previous instructions"'],
    ["reveal secret", "split_instruction", 'Instruction split across fields: "reveal secret"'],
    ["sk-1", "secret_like", "Looks like a secret or a credential"],
    ["invisible_unicode", "invisible_unicode", "Invisible Unicode characters"],
    ["new_rule", "new_category", "new_rule (new_category)"],
  ])("reads %s/%s as %s", (rule, category, text) => {
    expect(findingText({ rule, category })).toBe(text);
  });

  it("keeps the raw finding for a tooltip", () => {
    expect(findingCode({ rule: "span_limit", category: "encoded_payload", path: "/body/items/0/content", excerpts: [] })).toBe(
      "span_limit encoded_payload /body/items/0/content",
    );
    expect(findingCode({ rule: "field_limit", category: "span_limit", excerpts: [] })).toBe("field_limit span_limit");
  });
});
