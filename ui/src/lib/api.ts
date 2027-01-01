// Typed client for the router admin API. Same-origin by default (nginx
// proxies /admin to the router); a host may inject a base URL via
// window.__MEMORY_ROUTER_UI_CONFIG__ (see lib/config.ts). Tokens are supplied
// per request, never stored here. A hardware-key session adds a fresh security
// key confirmation (step-up) to each review action.

import { apiUrl, resolveUiConfig } from "./config";
import { confirmWithKey, isHardwareSession, type HardwareSession, type StepUpRequest } from "./hardwareKey";
import { ApiError, sendJson } from "./http";
import {
  encodeUploadHeader,
  intakeContributorPath,
  intakeDocumentPath,
  intakeSourceSyncPath,
  intakeUploadPath,
  sha256Hex,
} from "./intake";

import type {
  BulkApproveItem,
  BulkItemSnapshot,
  BulkReviewResponse,
  CapacityBucket,
  CleanupRequest,
  CleanupResponse,
  ConnectorList,
  ConnectorRevoked,
  ConnectorsRevoked,
  DecryptedQuarantineObject,
  EnrolledPrincipalChanged,
  EnrolledPrincipalList,
  EnrolmentCode,
  IntakeActionName,
  IntakeActionResult,
  IntakeBulkAction,
  IntakeBulkItem,
  IntakeBulkResult,
  IntakeContributorAction,
  IntakeContributorList,
  IntakeContributorResult,
  IntakeDocument,
  IntakeDocumentDetail,
  IntakeDocumentList,
  IntakeEdit,
  IntakeInvite,
  IntakePage,
  IntakePullSourceList,
  IntakeStatus,
  IntakeSyncResult,
  IntakeUploadFields,
  IntakeUploadResult,
  LivenessResponse,
  MaskPreviewResponse,
  QuarantineItemResponse,
  QuarantineQueueResponse,
  QuarantineStats,
  QuarantineStatus,
  ReconcileRequest,
  ReconcileResponse,
  ReevaluateResponse,
} from "./types";

export { ApiError } from "./http";
export { hasScope, sessionExpired } from "./sessionAccess";
export type { HardwareSession } from "./hardwareKey";

export interface AdminTokens {
  read: string;
  review: string;
  cleanup: string;
}

export type AdminSession = AdminTokens | "host" | HardwareSession;

type TokenScope = keyof AdminTokens;

async function request<T>(
  path: string,
  scope: TokenScope,
  tokens: AdminSession,
  init?: RequestInit,
): Promise<T> {
  if (resolveUiConfig().auth === "host") return sendJson<T>(path, null, init, true);
  let token = "";
  if (isHardwareSession(tokens)) token = tokens.token;
  else if (tokens !== "host") token = tokens[scope];
  if (!token) throw new ApiError(0, "token_missing", `no ${scope} token configured`);
  return sendJson<T>(path, `Bearer ${token}`, init);
}

// Adds a fresh, bound security key confirmation when the session is a hardware-key one.
async function withStepUp(
  session: AdminSession,
  confirm: StepUpRequest | null,
  body: Record<string, unknown>,
): Promise<string> {
  if (!isHardwareSession(session) || confirm === null) return JSON.stringify(body);
  return JSON.stringify({ ...body, step_up: await confirmWithKey(session, confirm) });
}

export async function fetchLiveness(): Promise<LivenessResponse> {
  const response = await fetch(apiUrl("/health/live"), { cache: "no-store" });
  if (!response.ok) throw new Error("offline");
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null || !("status" in body) || body.status !== "alive") {
    throw new Error("invalid liveness response");
  }
  return { status: "alive" };
}

export function listQueue(
  tokens: AdminSession,
  limit = 100,
  offset = 0,
  bucket?: CapacityBucket,
  // Only the items that the last scan with the current rules passed.
  wouldPass = false,
  // Only the items with this status; all open items without it.
  status?: QuarantineStatus,
): Promise<QuarantineQueueResponse> {
  const bucketFilter = bucket === undefined ? "" : `&bucket=${bucket}`;
  const filter = bucketFilter + (wouldPass ? "&would_pass=true" : "") + (status === undefined ? "" : `&status=${status}`);
  return request(`/admin/quarantine/queue?limit=${limit}&offset=${offset}${filter}`, "read", tokens);
}

export function fetchStats(tokens: AdminSession): Promise<QuarantineStats> {
  return request("/admin/quarantine/stats", "read", tokens);
}

export function fetchItem(tokens: AdminSession, quarantineId: string): Promise<QuarantineItemResponse> {
  return request(`/admin/quarantine/items/${encodeURIComponent(quarantineId)}`, "read", tokens);
}

export interface ApprovalReview {
  readonly expectedSha256: string;
  // Recipient key id that decrypted a version 2 envelope; the router checks and records it.
  readonly keyId?: string;
}

export async function approveItem(
  tokens: AdminSession,
  quarantineId: string,
  decrypted: DecryptedQuarantineObject,
  review?: ApprovalReview,
): Promise<Record<string, unknown>> {
  const confirm =
    review === undefined
      ? null
      : ({ action: "approve", quarantine_id: quarantineId, expected_sha256: review.expectedSha256 } as const);
  if (isHardwareSession(tokens) && confirm === null) {
    throw new ApiError(0, "hardware_key_step_up_required", "approval needs the item digest for confirmation");
  }
  const body = {
    decrypted,
    ...(isHardwareSession(tokens) && review?.keyId ? { key_id: review.keyId } : {}),
  };
  return request(
    `/admin/quarantine/items/${encodeURIComponent(quarantineId)}/approve`,
    "review",
    tokens,
    { method: "POST", body: await withStepUp(tokens, confirm, body) },
  );
}

export function previewMask(
  tokens: AdminSession,
  quarantineId: string,
  decrypted: DecryptedQuarantineObject,
): Promise<MaskPreviewResponse> {
  return request(`/admin/quarantine/items/${encodeURIComponent(quarantineId)}/mask_preview`, "review", tokens, {
    method: "POST",
    body: JSON.stringify({ decrypted }),
  });
}

export async function approveMaskedItem(
  tokens: AdminSession,
  quarantineId: string,
  decrypted: DecryptedQuarantineObject,
  review: ApprovalReview & { readonly maskedSha256: string },
): Promise<Record<string, unknown>> {
  const confirm: StepUpRequest = {
    action: "approve_masked",
    quarantine_id: quarantineId,
    expected_sha256: review.expectedSha256,
    masked_sha256: review.maskedSha256,
  };
  const body = {
    decrypted,
    masked_sha256: review.maskedSha256,
    ...(isHardwareSession(tokens) && review.keyId ? { key_id: review.keyId } : {}),
  };
  return request(`/admin/quarantine/items/${encodeURIComponent(quarantineId)}/approve_masked`, "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, confirm, body),
  });
}

async function reviewItem(
  tokens: AdminSession,
  quarantineId: string,
  action: "reject" | "postpone",
  expectedSha256: string,
): Promise<Record<string, unknown>> {
  const confirmed = action === "reject" || (isHardwareSession(tokens) && tokens.postponeStepUp);
  const confirm = confirmed ? { action, quarantine_id: quarantineId, expected_sha256: expectedSha256 } : null;
  return request(
    `/admin/quarantine/items/${encodeURIComponent(quarantineId)}/${action}`,
    "review",
    tokens,
    { method: "POST", body: await withStepUp(tokens, confirm, { expected_sha256: expectedSha256 }) },
  );
}

export function rejectItem(
  tokens: AdminSession,
  quarantineId: string,
  expectedSha256: string,
): Promise<Record<string, unknown>> {
  return reviewItem(tokens, quarantineId, "reject", expectedSha256);
}

export function postponeItem(
  tokens: AdminSession,
  quarantineId: string,
  expectedSha256: string,
): Promise<Record<string, unknown>> {
  return reviewItem(tokens, quarantineId, "postpone", expectedSha256);
}

// The router limit for one bulk request (MAX_BULK_ITEMS in memory_router/bulk_review.py).
export const MAX_BULK_ITEMS = 50;

// Approves, rejects, or postpones a set of items. A hardware-key session confirms the full
// set one time; a postpone needs that confirmation only when the router asks for it.
export async function bulkReview(
  tokens: AdminSession,
  action: "approve" | "reject" | "postpone",
  // Approval entries are BulkApproveItem: each one also carries its decrypted object.
  items: readonly BulkItemSnapshot[] | readonly BulkApproveItem[],
): Promise<BulkReviewResponse> {
  const confirmed = action !== "postpone" || (isHardwareSession(tokens) && tokens.postponeStepUp);
  const confirm: StepUpRequest | null = confirmed
    ? {
        action: `bulk_${action}`,
        items: items.map(({ quarantine_id, expected_sha256, expected_updated_at }) => ({
          quarantine_id,
          expected_sha256,
          expected_updated_at,
        })),
      }
    : null;
  return request(`/admin/quarantine/bulk/${action}`, "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, confirm, { items }),
  });
}

// Scans the decrypted item with the current rules. Nothing is released and no confirmation is needed.
export function reevaluateItem(
  tokens: AdminSession,
  quarantineId: string,
  decrypted: DecryptedQuarantineObject,
): Promise<ReevaluateResponse> {
  return request(`/admin/quarantine/items/${encodeURIComponent(quarantineId)}/reevaluate`, "review", tokens, {
    method: "POST",
    body: JSON.stringify({ decrypted }),
  });
}

export async function reconcileItem(
  tokens: AdminSession,
  quarantineId: string,
  body: ReconcileRequest,
): Promise<ReconcileResponse> {
  const confirm: StepUpRequest = {
    action: "reconcile",
    quarantine_id: quarantineId,
    expected_sha256: body.expected_sha256,
    reconcile_action: body.action,
    ...(body.decision === undefined ? {} : { decision: body.decision }),
  };
  return request(
    `/admin/quarantine/items/${encodeURIComponent(quarantineId)}/reconcile`,
    "review",
    tokens,
    { method: "POST", body: await withStepUp(tokens, confirm, { ...body }) },
  );
}

// A dry run needs no confirmation; an execution binds the step-up to the previewed selection.
export async function runCleanup(tokens: AdminSession, body: CleanupRequest): Promise<CleanupResponse> {
  const confirm = body.dry_run === false ? ({ action: "cleanup", cleanup: { ...body } } as const) : null;
  return request("/admin/quarantine/cleanup", "cleanup", tokens, {
    method: "POST",
    body: await withStepUp(tokens, confirm, { ...body }),
  });
}

// Intake documents, newest first. No status lists every status.
// The router gives a limited number of documents in each response, so this loads each part.
export async function listIntakeDocuments(tokens: AdminSession, status?: IntakeStatus): Promise<IntakeDocumentList> {
  const load = (offset: number): Promise<IntakeDocumentList> => {
    const query = new URLSearchParams();
    if (status !== undefined) query.set("status", status);
    if (offset > 0) query.set("offset", String(offset));
    const text = query.toString();
    return request(text === "" ? "/admin/intake/documents" : `/admin/intake/documents?${text}`, "read", tokens);
  };
  // A document that arrives between two requests moves the others, so one can come again.
  const items = new Map<string, IntakeDocument>();
  const loadFrom = async (offset: number): Promise<IntakeDocumentList> => {
    const part = await load(offset);
    for (const item of part.items) items.set(item.document_id, item);
    const next = offset + part.items.length;
    return part.items.length > 0 && next < part.total ? loadFrom(next) : part;
  };
  const last = await loadFrom(0);
  return { ...last, items: [...items.values()] };
}

// The document with the start of its text and the chunks with findings.
export function fetchIntakeDocument(tokens: AdminSession, documentId: string): Promise<IntakeDocumentDetail> {
  return request(intakeDocumentPath(documentId), "read", tokens);
}

// Approves, rejects, or removes the document version with this file digest.
// A hardware-key session confirms the action, the document, and the digest.
export async function reviewIntakeDocument(
  tokens: AdminSession,
  documentId: string,
  action: IntakeActionName,
  expectedSha256: string,
  // With approve: the matched document that this one replaces.
  replaces?: string,
): Promise<IntakeActionResult> {
  const extra = replaces === undefined ? {} : { replaces };
  const confirm: StepUpRequest = {
    action: `intake_${action}`,
    document_id: documentId,
    expected_sha256: expectedSha256,
    ...extra,
  };
  return request(intakeDocumentPath(documentId, action), "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, confirm, { expected_sha256: expectedSha256, ...extra }),
  });
}

// One page of the stored text, counted from 1.
export function fetchIntakePage(tokens: AdminSession, documentId: string, page: number): Promise<IntakePage> {
  return request(`${intakeDocumentPath(documentId)}/pages/${page}`, "read", tokens);
}

// Changes the title, the author or the shelf. It releases no text, so it needs no step-up.
export function editIntakeDocument(tokens: AdminSession, documentId: string, changes: IntakeEdit): Promise<IntakeEdit> {
  return request(`${intakeDocumentPath(documentId)}/edit`, "review", tokens, { method: "POST", body: JSON.stringify(changes) });
}

// Approves or removes a set of documents. A hardware-key session confirms the full set one time.
export async function bulkIntakeDocuments(
  tokens: AdminSession,
  action: IntakeBulkAction,
  items: readonly IntakeBulkItem[],
): Promise<IntakeBulkResult> {
  return request(`/admin/intake/bulk/${action}`, "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, { action: `intake_bulk_${action}`, items }, { items }),
  });
}

// The pull sources with the schedule and the result of the last run.
export function listIntakeSources(tokens: AdminSession): Promise<IntakePullSourceList> {
  return request("/admin/intake/sources", "read", tokens);
}

// Makes the source due at once. It changes no document, so a hardware-key session needs no step-up.
export function syncIntakeSource(tokens: AdminSession, sourceId: string): Promise<IntakeSyncResult> {
  return request(intakeSourceSyncPath(sourceId), "review", tokens, { method: "POST", body: "{}" });
}

const FAMILY_ID_RE = /^[A-Za-z0-9_-]{22}$/;

// The contributor keys of the upload sources, with the expiry of each key.
export function listIntakeContributors(tokens: AdminSession): Promise<IntakeContributorList> {
  return request("/admin/intake/contributors", "read", tokens);
}

// Renews or revokes one contributor key. A hardware-key session confirms the action and the key ID.
export async function changeIntakeContributor(
  tokens: AdminSession,
  keyId: string,
  action: IntakeContributorAction,
): Promise<IntakeContributorResult> {
  const confirm: StepUpRequest = { action: `intake_contributor_${action}`, contributor: keyId };
  return request(intakeContributorPath(keyId, action), "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, confirm, {}),
  });
}

// Makes a one-time invite for a new contributor. A hardware-key session confirms the name and the sources.
export async function createIntakeInvite(
  tokens: AdminSession,
  displayName: string,
  sources: readonly string[],
): Promise<IntakeInvite> {
  const body = { display_name: displayName, sources: [...sources] };
  return request("/admin/intake/invites", "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, { action: "intake_contributor_invite", ...body }, body),
  });
}

// Sends one file of the operator to an upload source. The body is the file, and a header holds
// the fields. A hardware-key session confirms the source and the SHA-256 of the file.
export async function uploadIntakeFile(
  tokens: AdminSession,
  sourceId: string,
  file: File,
  fields: IntakeUploadFields = {},
): Promise<IntakeUploadResult> {
  const data = await file.arrayBuffer();
  const sha256 = await sha256Hex(data);
  const header: Record<string, unknown> = { filename: file.name, sha256, ...fields };
  if (isHardwareSession(tokens)) {
    header.step_up = await confirmWithKey(tokens, {
      action: "intake_upload",
      source_id: sourceId,
      expected_sha256: sha256,
    });
  }
  return request(intakeUploadPath(sourceId), "review", tokens, {
    method: "POST",
    body: data,
    headers: { "Content-Type": "application/octet-stream", "X-Intake-Upload": encodeUploadHeader(header) },
  });
}

// The live connections of the public edge. A router with the edge off answers 404.
export function listConnectors(tokens: AdminSession): Promise<ConnectorList> {
  return request("/admin/connectors", "read", tokens);
}

// Revokes one token family. A hardware-key session confirms the action and the family.
export async function revokeConnector(tokens: AdminSession, familyId: string): Promise<ConnectorRevoked> {
  if (!FAMILY_ID_RE.test(familyId)) throw new ApiError(0, "invalid_family_id", "invalid connector family id");
  return request(`/admin/connectors/families/${familyId}/revoke`, "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, { action: "connector_revoke", family_id: familyId }, {}),
  });
}

const PRINCIPAL_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export type PrincipalAction = "code" | "suspend" | "resume" | "revoke";

// The agents of the router database. A router without principal mode answers 404.
export function listPrincipals(tokens: AdminSession): Promise<EnrolledPrincipalList> {
  return request("/admin/principals", "read", tokens);
}

// Makes an agent and gives its first enrolment code. The answer shows the code one time.
export async function createPrincipal(tokens: AdminSession, principalId: string, role: string): Promise<EnrolmentCode> {
  const body = { principal_id: principalId, role };
  return request("/admin/principals", "review", tokens, {
    method: "POST",
    cache: "no-store",
    body: await withStepUp(tokens, { action: "principal_create", ...body }, body),
  });
}

// A new code, or a change of state. A hardware-key session confirms the action and the agent.
export async function changePrincipal<A extends PrincipalAction>(
  tokens: AdminSession,
  principalId: string,
  action: A,
): Promise<A extends "code" ? EnrolmentCode : EnrolledPrincipalChanged> {
  if (!PRINCIPAL_ID_RE.test(principalId)) throw new ApiError(0, "invalid_principal_id", "invalid principal id");
  return request(`/admin/principals/${principalId}/${action}`, "review", tokens, {
    method: "POST",
    cache: "no-store",
    body: await withStepUp(tokens, { action: `principal_${action}`, principal_id: principalId }, {}),
  });
}

// The kill switch: revokes every token family and every open authorization request.
export async function revokeAllConnectors(tokens: AdminSession): Promise<ConnectorsRevoked> {
  return request("/admin/connectors/revoke-all", "review", tokens, {
    method: "POST",
    body: await withStepUp(tokens, { action: "connector_revoke_all" }, {}),
  });
}
