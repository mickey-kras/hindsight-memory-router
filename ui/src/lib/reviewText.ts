import { HardwareKeyError } from "./hardwareKey";
import { ApiError } from "./http";
import { REASON_LABEL, shortId } from "./format";
import { REASONS } from "./types";
import type { CapacityBucket, QuarantineScanFinding, QuarantineWarnings, ReviewReason } from "./types";

// Plain-language text for codes the router returns. The code itself stays
// available as a tooltip; nothing here changes what the router stores.

const SESSION_ENDED = "The console session ended. Sign in again with your security key, then retry.";
const IN_REVIEW = "Another review of this item is in progress. Wait, then refresh and retry.";

// Review, cleanup, and hardware-key codes from memory_router (admin.py,
// review_repository.py, maintenance.py, hardware_key*.py). Other codes show as "code: message".
const ERROR_TEXT: Readonly<Record<string, string>> = {
  quarantine_review_changed: "This item changed since you opened it (it was blocked again). Refresh and retry.",
  quarantine_hash_mismatch: "The decrypted content does not match the stored item. Decrypt the item again and retry.",
  quarantine_metadata_mismatch: "The decrypted content does not match the stored record of this item. The router refused the action.",
  quarantine_already_finalized: "This item was already reviewed. Refresh the list.",
  quarantine_expired: "This item expired. It can no longer be reviewed.",
  quarantine_not_found: "This item no longer exists. Refresh the list.",
  quarantine_payload_unavailable: "The stored content of this item is no longer available.",
  quarantine_item_in_review: IN_REVIEW,
  quarantine_request_in_review: IN_REVIEW,
  quarantine_cleanup_changed: "The selection changed after the preview. Run the preview again.",
  expected_count_required: "Run a preview before you execute the cleanup.",
  postpone_limit_reached: "This item reached the postpone limit. Approve it, reject it, or let it expire.",
  invalid_review_action: "This action does not apply to this item.",
  mask_incomplete: "The masked text still has findings, so the item stays held.",
  mask_changed: "The masked text differs from the preview. Close the preview and open it again.",
  mask_not_applicable: "This item has no secret value to mask.",
  recipient_key_mismatch: "The decryption key is not a recipient of this item.",
  hardware_key_session_required: SESSION_ENDED,
  hardware_key_step_up_required: "This action needs a new security key confirmation. Retry.",
  hardware_key_challenge_invalid: "The security key prompt expired. Retry.",
  hardware_key_binding_mismatch: "The security key confirmation was for another action or item. Retry.",
  hardware_key_assertion_invalid: "The router could not verify the security key. Retry with an enrolled key.",
  hardware_key_session_capacity: "Too many console sessions are open. Wait a few minutes, then sign in again.",
  hardware_key_cancelled: "The security key prompt was cancelled or timed out.",
  intake_state_conflict: "This document changed state since you opened it. Refresh and retry.",
  intake_document_changed: "This document changed since you opened it. Refresh and retry.",
  intake_document_not_found: "This document no longer exists. Refresh the list.",
  network_error: "The router is unreachable.",
};

export interface ErrorText {
  readonly text: string;
  // The raw router code when text is a plain-language replacement for it.
  readonly code?: string;
}

export function errorText(code: string, message: string): ErrorText {
  const plain = ERROR_TEXT[code];
  return plain === undefined ? { text: `${code}: ${message}` } : { text: plain, code };
}

// Router and security key failures in plain language; anything else gets the fallback.
export function describeError(error: unknown, fallback: string): ErrorText {
  if (error instanceof ApiError || error instanceof HardwareKeyError) return errorText(error.code, error.message);
  return { text: fallback };
}

export interface BulkFailure {
  readonly id: string;
  readonly reason: string;
}

// One sentence per distinct reason, with the items it applies to.
export function bulkFailureText(failures: readonly BulkFailure[]): string {
  const byReason = new Map<string, string[]>();
  for (const failure of failures) {
    byReason.set(failure.reason, [...(byReason.get(failure.reason) ?? []), shortId(failure.id)]);
  }
  const reasons = [...byReason].map(([reason, ids]) => `${reason} (${ids.join(", ")})`);
  return `${failures.length} ${failures.length === 1 ? "item" : "items"} not changed. ${reasons.join(" ")}`;
}

export interface WarningLine {
  // The condition, in a few words.
  readonly lead: string;
  // What happens next.
  readonly text: string;
  readonly kind: "limit" | "expiry";
}

// The conditions in one review list that need attention before the router rejects or expires items.
export function warningLines(warnings: QuarantineWarnings, bucket: CapacityBucket): WarningLine[] {
  const lines: WarningLine[] = warnings.principals_near_cap
    .filter((entry) => entry.bucket === bucket)
    .map((entry) => {
      const who = entry.unknown_writer ? "Unknown writers" : (entry.principal_id ?? "A principal");
      const what = entry.bucket === "write" ? "writes" : "reads";
      return entry.at_cap
        ? {
            kind: "limit",
            lead: `${who} reached the limit: ${entry.pending_items} of ${entry.limit} pending.`,
            text: `The router now rejects new ${what} that need a review. Review items to make room.`,
          }
        : {
            kind: "limit",
            lead: `${who} is near the limit: ${entry.pending_items} of ${entry.limit} pending.`,
            text: `At ${entry.limit}, the router rejects new ${what} that need a review.`,
          };
    });
  const expiring = warnings.expiring_by_bucket[bucket];
  if (expiring > 0) {
    lines.push({
      kind: "expiry",
      lead: `${expiring} ${expiring === 1 ? "item expires" : "items expire"} within ${warnings.expiry_warning_days} days.`,
      text: "The router deletes an expired item without a review.",
    });
  }
  return lines;
}

// Why the router held an item, from its reason code alone (known before decryption).
const REASON_TEXT: Record<ReviewReason, string> = {
  unknown_writer: "The writer is not registered with the router.",
  suspicious_content: "The security scan flagged the content of this write.",
  scan_incomplete: "The security scan reached a limit before it finished. No rule matched the content.",
  suspicious_query: "The security scan flagged the query of this read.",
  recalled_suspicious_memory: "The security scan flagged a stored memory when it was recalled.",
  recalled_suspicious_supplemental: "The security scan flagged supplemental data in a recall result.",
  recalled_suspicious_aggregate: "The security scan flagged the combined text of a recall result.",
  denied_endpoint: "The caller used an endpoint that the router denies.",
  auth_failed: "The caller did not authenticate.",
  suspicious_request: "The security scan flagged a request to the provider API.",
  unknown_api_writer: "An unregistered writer called the provider API.",
  suspicious_provider_response: "The security scan flagged a response from the memory provider.",
  openclaw_suspicious_request: "The security scan flagged a request to the provider API.",
  openclaw_unknown_writer: "An unregistered writer called the provider API.",
  openclaw_suspicious_provider_response: "The security scan flagged a response from the memory provider.",
};

export function reasonText(reason: ReviewReason): string {
  return REASON_TEXT[reason];
}

// Reason codes also appear as the action of a security event. The label is
// product-neutral; the stored code does not change.
export function actionLabel(action: string): string {
  return (REASONS as readonly string[]).includes(action) ? REASON_LABEL[action as ReviewReason] : action;
}

// Scanner limits (category span_limit): the scan stopped early, so the router held the item.
const LIMIT_TEXT: Readonly<Record<string, string>> = {
  time_limit: "The scan ran out of time before it finished",
  field_limit: "The request has more fields than the scan checks",
  query_field_limit: "The query has more fields than the scan checks",
  field_size_limit: "A field is larger than the scan limit",
  unicode_size_limit: "A field has more non-ASCII text than the scan checks",
  window_limit: "The check for text spread across fields ran out of budget",
  split_base64_limit: "The check for encoded text spread across fields ran out of budget",
  confusable_variant_limit: "The look-alike character check ran out of budget",
  invalid_query_json: "A query parameter is not valid JSON",
  invalid_query_unicode: "A query parameter is not valid Unicode",
};

const ENCODED_TEXT: Readonly<Record<string, string>> = {
  span_limit: "Encoded-text check ran out of budget",
  invalid_base64: "Encoded text could not be decoded",
  decoded_size_limit: "Decoded text is larger than the scan limit",
  invalid_utf8: "Encoded text does not decode to readable text",
  unsafe_base64: "Encoded text hides flagged content",
};

const CATEGORY_TEXT: Readonly<Record<string, string>> = {
  secret_like: "Looks like a secret or a credential",
  tool_abuse: "Instruction to misuse a tool",
  permission_rewrite: "Attempt to change permissions",
  excessive_autonomy: "Request for unchecked autonomous action",
  invisible_unicode: "Invisible Unicode characters",
  confusable_unicode: "Look-alike Unicode characters",
};

// Plain-language reason for one scan finding. Unknown findings show their raw rule and category.
export function findingText(finding: Pick<QuarantineScanFinding, "rule" | "category">): string {
  const { rule, category } = finding;
  if (category === "span_limit") return LIMIT_TEXT[rule] ?? "A scan limit was reached before the scan finished";
  if (category === "encoded_payload") return ENCODED_TEXT[rule] ?? "Encoded text was flagged";
  if (category === "prompt_injection") return `Prompt-injection phrase: "${rule}"`;
  if (category === "split_instruction") return `Instruction split across fields: "${rule}"`;
  return CATEGORY_TEXT[category] ?? `${rule} (${category})`;
}

// The raw finding as the scanner stored it, for a tooltip.
export function findingCode(finding: QuarantineScanFinding): string {
  return [finding.rule, finding.category, finding.path].filter((part) => part !== undefined).join(" ");
}
