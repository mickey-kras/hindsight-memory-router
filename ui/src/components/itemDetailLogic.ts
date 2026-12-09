import {
  approveItem,
  postponeItem,
  reconcileItem,
  rejectItem,
  type AdminSession,
} from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import type { DecryptKey } from "../lib/prfDecrypt";
import { hasScope } from "../lib/sessionAccess";
import { PQ_ENVELOPE_VERSION, PQ_ONLY_KEY_WRAP } from "../lib/pqWrap";
import { DecryptError, decryptEnvelope, pqShareOf, type PqKey } from "../lib/quarantineCrypto";
import { decryptWithReviewAgentKeyId } from "../lib/reviewAgent";
import type {
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineKind,
  ReconcileAction,
} from "../lib/types";

// State-free ItemDetail logic, kept out of the component so it is unit-testable
// without a DOM.

export type PendingAction = "approve" | "reject" | ReconcileAction | null;
export type OpenAction = "approve" | "reject" | ReconcileAction;
export type RunnableAction = OpenAction | "postpone";

export interface ActionContext {
  readonly tokens: AdminSession;
  readonly item: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject | null;
  readonly onAction: (message: string) => void;
  // Recipient key id that decrypted the item; a hardware-key approval reports it.
  readonly keyId?: string;
}

export async function executeAction(action: RunnableAction, ctx: ActionContext): Promise<void> {
  if (action === "approve") {
    await approveAction(ctx);
    return;
  }
  if (action === "reject") {
    await rejectAction(ctx);
    return;
  }
  if (action === "postpone") {
    await postponeAction(ctx);
    return;
  }
  await reconcileAction(action, ctx);
}

export async function approveAction(ctx: ActionContext): Promise<void> {
  if (!ctx.decrypted) throw new Error("decrypt the item before approving");
  const result = isHardwareSession(ctx.tokens)
    ? await approveItem(ctx.tokens, ctx.item.quarantine_id, ctx.decrypted, {
        expectedSha256: ctx.item.sha256,
        ...(ctx.keyId ? { keyId: ctx.keyId } : {}),
      })
    : await approveItem(ctx.tokens, ctx.item.quarantine_id, ctx.decrypted);
  ctx.onAction(approvalMessage(ctx.item, result));
}

export function approvalMessage(item: QuarantineItemSummary, result: Record<string, unknown>): string {
  if (item.kind !== "blocked_content") return `approved ${item.quarantine_id}`;
  if (result.exception_active === true) {
    return `approved exact exception ${item.quarantine_id}; applies to matching later calls`;
  }
  return `classified ${item.quarantine_id} as false positive; content remains blocked`;
}

export async function rejectAction(ctx: ActionContext): Promise<void> {
  await rejectItem(ctx.tokens, ctx.item.quarantine_id, ctx.item.sha256);
  ctx.onAction(rejectionMessage(ctx.item));
}

export function rejectionMessage(item: QuarantineItemSummary): string {
  if (item.kind === "blocked_content") {
    return `classified ${item.quarantine_id} as true positive; content remains blocked`;
  }
  return `rejected ${item.quarantine_id}`;
}

export async function postponeAction(ctx: ActionContext): Promise<void> {
  await postponeItem(ctx.tokens, ctx.item.quarantine_id, ctx.item.sha256);
  ctx.onAction(`postponed ${ctx.item.quarantine_id}`);
}

export async function reconcileAction(action: ReconcileAction, ctx: ActionContext): Promise<void> {
  await reconcileItem(ctx.tokens, ctx.item.quarantine_id, {
    action,
    ...reconcileDecision(ctx.item.kind),
    expected_sha256: ctx.item.sha256,
    expected_updated_at: ctx.item.updated_at,
  });
  ctx.onAction(`reconciled ${ctx.item.quarantine_id} (${action})`);
}

export function reconcileDecision(
  kind: QuarantineItemSummary["kind"],
): { decision: "approve" } | { decision: "reject" } | Record<string, never> {
  if (kind === "retain_request") return { decision: "approve" };
  if (kind === "recalled_memory") return { decision: "reject" };
  return {};
}

export function extractOrderedPayload(decrypted: DecryptedQuarantineObject | null): string | null {
  if (!decrypted || typeof decrypted.payload !== "object" || decrypted.payload === null) {
    return null;
  }
  if (!("ordered_payload_json" in decrypted.payload)) return null;
  return typeof decrypted.payload.ordered_payload_json === "string"
    ? decrypted.payload.ordered_payload_json
    : null;
}

// The actions that the status and the kind of an item allow.
export interface ReviewState {
  readonly canReview: boolean;
  readonly canApprove: boolean;
  readonly canReject: boolean;
  readonly canReconcile: boolean;
  readonly canFinalize: boolean;
  readonly supportsApproval: boolean;
  readonly showApprove: boolean;
  // At least one action applies; otherwise there is no action bar.
  readonly actionable: boolean;
}

const APPROVAL_KINDS: ReadonlySet<QuarantineKind> = new Set(["retain_request", "recalled_memory", "blocked_content"]);

export function reviewState(record: QuarantineItemSummary): ReviewState {
  const canFinalize = record.status === "review_side_effect_completed";
  const canApprove = canFinalize && record.kind === "retain_request";
  const canReview = record.status === "pending" || record.status === "postponed";
  const canReconcile = record.status === "review_side_effect_started";
  const supportsApproval = APPROVAL_KINDS.has(record.kind);
  return {
    canReview,
    canApprove,
    canReject: canFinalize && record.kind === "recalled_memory",
    canReconcile,
    canFinalize,
    supportsApproval,
    showApprove: (canReview && supportsApproval) || canApprove,
    actionable: canReview || canReconcile || canFinalize,
  };
}

// An action that waits for the reviewer to confirm it, for one version of an item.
export interface Confirmation {
  readonly action: OpenAction;
  readonly record: QuarantineItemSummary;
}

// The action to confirm, only while the item is still the version it was opened for.
export function pendingFor(confirmation: Confirmation | null, record: QuarantineItemSummary): OpenAction | null {
  if (confirmation === null) return null;
  const opened = confirmation.record;
  const same =
    opened.quarantine_id === record.quarantine_id &&
    opened.sha256 === record.sha256 &&
    opened.updated_at === record.updated_at &&
    opened.status === record.status;
  return same ? confirmation.action : null;
}

export function approveLabel(canFinalize: boolean, kind: QuarantineKind): string {
  if (canFinalize) return "Finalize approval";
  if (kind === "blocked_content") return "Report false positive";
  if (kind === "recalled_memory") return "Keep memory";
  return "Approve into memory";
}

export function rejectLabel(canFinalize: boolean, kind: QuarantineKind): string {
  if (canFinalize) return "Finalize rejection";
  if (kind === "blocked_content") return "Confirm block";
  if (kind === "recalled_memory") return "Invalidate memory";
  if (kind === "retain_request") return "Reject";
  return "Dismiss";
}

const KIND_EXPLANATION: Record<QuarantineKind, string> = {
  retain_request:
    "A write was held before it reached memory. Approve stores the exact decrypted content; Reject drops it.",
  recalled_memory:
    "A stored memory looked unsafe when it was recalled. Keep memory lets it be returned again; Invalidate memory marks it invalid in Hindsight.",
  blocked_content:
    "Content was blocked before it reached the caller. Reporting a false positive can permit this exact content on later calls with the same identity, operation, banks, sources, and policy. Neither decision changes source memories or repeats a provider operation.",
  recall_request: "A read was blocked. Nothing is replayed; Dismiss closes the record.",
  security_event: "Audit record only: nothing was stored or returned. Dismiss closes it.",
};

export function kindExplanation(kind: QuarantineKind): string {
  return KIND_EXPLANATION[kind];
}

export function approveTitle(hasDecrypted: boolean, authorized: boolean): string {
  if (!hasDecrypted) return "decrypt first";
  if (!authorized) return "review token required";
  return "";
}

// Visible reason shown next to disabled actions; title attributes are not discoverable.
export function actionHint(canApprove: boolean, hasDecrypted: boolean, authorized: boolean): string | null {
  if (!authorized) return "Actions need a review token.";
  if (canApprove && !hasDecrypted) return "Decrypt the item to enable approval.";
  return null;
}

export function reviewTokenTitle(authorized: boolean): string {
  return authorized ? "" : "review token required";
}

export function confirmPrompt(pendingAction: OpenAction, kind: QuarantineKind): string {
  if (pendingAction === "approve") {
    if (kind === "blocked_content") {
      return "Report this exact finding as a false positive? Eligible approvals permit matching later calls until expiry or revocation. Older review items remain blocked. Other findings still block.";
    }
    if (kind === "recalled_memory") {
      return "Keep this memory? It can be recalled again. The exact decrypted object is submitted for hash verification.";
    }
    return "Approve into memory? The exact decrypted object is submitted for hash verification.";
  }
  if (pendingAction === "reject") {
    if (kind === "blocked_content") {
      return "Confirm the block? Content stays blocked and source memories do not change.";
    }
    if (kind === "recalled_memory") return "Invalidate this memory in Hindsight?";
    if (kind === "retain_request") return "Reject this write? It is not stored.";
    return "Dismiss this record?";
  }
  if (pendingAction === "confirmed_applied") {
    return "Confirm the side effect reached Hindsight? The original decision is finalized without re-calling Hindsight.";
  }
  return "Confirm the side effect never reached Hindsight? The item returns to postponed for normal retry.";
}

export function confirmLabel(busy: boolean, pendingAction: OpenAction): string {
  if (busy) return "working...";
  if (pendingAction === "approve" || pendingAction === "reject") return "Confirm";
  return "Confirm reconcile";
}

export function needsReviewAgent(detail: QuarantineItemResponse, useAgent: boolean): boolean {
  return detail.encrypted.encryption.provider !== undefined || useAgent;
}

export type DecryptPath = "local key" | "review agent" | "security key" | "security key and review agent";

// The label of the path that opened an item.
export function decryptedWithLabel(
  detail: QuarantineItemResponse,
  useAgent: boolean,
  hardwareKeyMode: boolean,
): DecryptPath {
  if (!needsReviewAgent(detail, useAgent)) return hardwareKeyMode ? "security key" : "local key";
  return detail.encrypted.version === PQ_ENVELOPE_VERSION ? "security key and review agent" : "review agent";
}

// "key" asks a security key for its decrypt key; "local" has a key in the tab.
export type DecryptMethod = "agent" | "local" | "either" | "key";

export interface DecryptContext {
  readonly hardwareKeyMode: boolean;
  readonly keyLoaded: boolean;
  readonly localKeyId?: string;
  // The key in the tab is the ML-KEM key of a security key.
  readonly pqUnlocked?: boolean;
  // Decrypt keys of the enrolled security keys (hardware-key mode).
  readonly securityKeys?: readonly DecryptKey[];
}

function isPq(detail: QuarantineItemResponse): boolean {
  return detail.encrypted.version === PQ_ENVELOPE_VERSION;
}

function pqUnlockedFor(detail: QuarantineItemResponse, context: DecryptContext): boolean {
  const recipients = detail.encrypted.encryption.pq_wrapped_keys ?? [];
  return context.pqUnlocked === true && recipients.some((entry) => entry.key_id === context.localKeyId);
}

// The decrypt keys of security keys that are recipients of this item.
export function itemSecurityKeys(detail: QuarantineItemResponse, keys: readonly DecryptKey[]): DecryptKey[] {
  const encryption = detail.encrypted.encryption;
  // A version 3 item opens only with the ML-KEM key of a security key.
  const recipients = (isPq(detail) ? encryption.pq_wrapped_keys : encryption.wrapped_keys) ?? [];
  return keys.filter((key) => recipients.some((entry) => entry.key_id === key.key_id));
}

function securityKeyOrAgent(detail: QuarantineItemResponse, context: DecryptContext): DecryptMethod {
  return itemSecurityKeys(detail, context.securityKeys ?? []).length > 0 ? "key" : "agent";
}

function pqDecryptMethod(detail: QuarantineItemResponse, context: DecryptContext): DecryptMethod {
  if (!pqUnlockedFor(detail, context)) return securityKeyOrAgent(detail, context);
  // The hybrid key wrap needs the security key first, then the review agent.
  return detail.encrypted.encryption.key_wrap === PQ_ONLY_KEY_WRAP ? "local" : "agent";
}

// The envelope and the session decide the method. "either" means that no key is in the tab yet.
export function decryptMethod(detail: QuarantineItemResponse, context: DecryptContext): DecryptMethod {
  const encryption = detail.encrypted.encryption;
  if (encryption.provider !== undefined) return "agent";
  if (isPq(detail)) return pqDecryptMethod(detail, context);
  const recipients = encryption.wrapped_keys;
  const unlocked = context.keyLoaded && recipients?.some((entry) => entry.key_id === context.localKeyId) === true;
  if (context.hardwareKeyMode) return unlocked ? "local" : securityKeyOrAgent(detail, context);
  if (!context.keyLoaded) return "either";
  if (recipients === undefined || context.localKeyId === undefined) return "local";
  return unlocked ? "local" : "agent";
}

function pqHint(detail: QuarantineItemResponse, context: DecryptContext): string | null {
  const hybrid = detail.encrypted.encryption.key_wrap !== PQ_ONLY_KEY_WRAP;
  const method = decryptMethod(detail, context);
  if (method === "local") return null;
  if (pqUnlockedFor(detail, context)) return "The security key opened its share. The review agent opens the share of the token.";
  if (method === "agent") return "No enrolled security key can open this item.";
  if (context.keyLoaded) return "The unlocked key cannot open this item. Touch a security key that has ML-KEM decryption.";
  return hybrid
    ? "Touch an enrolled security key, then use the review agent. This item needs the two."
    : "Touch an enrolled security key to decrypt it.";
}

// Why this item gives no security-key decryption; null when it does or when no key is set up.
export function securityKeyHint(detail: QuarantineItemResponse, context: DecryptContext): string | null {
  const keys = context.securityKeys ?? [];
  if (isPq(detail)) return pqHint(detail, context);
  if (!context.hardwareKeyMode || keys.length === 0 || detail.encrypted.encryption.provider !== undefined) return null;
  const method = decryptMethod(detail, context);
  if (method === "agent") return "Quarantined before security-key decryption was enabled. Use the review agent.";
  if (method === "key" && context.keyLoaded) return "Not encrypted for the unlocked security key. Use another security key.";
  return null;
}

export interface DecryptOptions {
  readonly useAgent: boolean;
  readonly agentCredential: string;
  readonly tokens: AdminSession;
  readonly localKey: CryptoKey | null;
  // Recipient key id of localKey; selects its wrap in a multi-recipient envelope.
  readonly localKeyId?: string;
  // The unlocked ML-KEM key of a security key; version 3 envelopes need it.
  readonly pqKey?: PqKey;
}

export interface ItemDecryption {
  readonly decrypted: DecryptedQuarantineObject;
  readonly keyId?: string;
}

// Returns null when no local key is loaded yet; nothing to decrypt with.
export async function decryptItem(
  detail: QuarantineItemResponse,
  options: DecryptOptions,
): Promise<DecryptedQuarantineObject | null> {
  return (await decryptItemWithKeyId(detail, options))?.decrypted ?? null;
}

async function decryptPqItem(detail: QuarantineItemResponse, options: DecryptOptions): Promise<ItemDecryption> {
  const pqKey = options.pqKey;
  if (pqKey === undefined) throw new DecryptError("touch a security key first; this item needs its ML-KEM key");
  if (detail.encrypted.encryption.key_wrap === PQ_ONLY_KEY_WRAP) {
    return { decrypted: await decryptEnvelope(detail.encrypted, null, undefined, pqKey), keyId: pqKey.keyId };
  }
  if (!hasScope(options.tokens, "review")) throw new DecryptError("review token required");
  return decryptWithReviewAgentKeyId(detail.encrypted, options.agentCredential, await pqShareOf(detail.encrypted, pqKey));
}

// Also returns the recipient key id that opened a version 2 envelope.
export async function decryptItemWithKeyId(
  detail: QuarantineItemResponse,
  options: DecryptOptions,
): Promise<ItemDecryption | null> {
  if (isPq(detail)) return decryptPqItem(detail, options);
  if (needsReviewAgent(detail, options.useAgent)) {
    if (!hasScope(options.tokens, "review")) {
      throw new DecryptError("review token required");
    }
    return decryptWithReviewAgentKeyId(detail.encrypted, options.agentCredential);
  }
  if (!options.localKey) return null;
  const decrypted = await decryptEnvelope(detail.encrypted, options.localKey, options.localKeyId);
  const multiRecipient = detail.encrypted.version === 2 && options.localKeyId !== undefined;
  return multiRecipient ? { decrypted, keyId: options.localKeyId } : { decrypted };
}
