// Types mirror openapi/openapi.json (hindsight-memory-router). Keep in sync.

export type QuarantineKind =
  | "retain_request"
  | "recall_request"
  | "recalled_memory"
  | "security_event"
  | "blocked_content";

export type QuarantineStatus =
  | "pending"
  | "postponed"
  | "review_side_effect_started"
  | "review_side_effect_completed"
  | "reviewed_allowed"
  | "reviewed_blocked"
  | "superseded";

// The three openclaw_ codes are on records stored before the rename to neutral codes.
export const REASONS = [
  "unknown_writer",
  "suspicious_content",
  "scan_incomplete",
  "suspicious_query",
  "recalled_suspicious_memory",
  "recalled_suspicious_supplemental",
  "recalled_suspicious_aggregate",
  "denied_endpoint",
  "auth_failed",
  "suspicious_request",
  "unknown_api_writer",
  "suspicious_provider_response",
  "openclaw_suspicious_request",
  "openclaw_unknown_writer",
  "openclaw_suspicious_provider_response",
] as const;

export type ReviewReason = (typeof REASONS)[number];

export interface QuarantineItemSummary {
  quarantine_id: string;
  created_at: string;
  updated_at: string;
  kind: QuarantineKind;
  reason: ReviewReason;
  writer_id?: string;
  source?: string;
  source_bank?: string;
  source_memory_id?: string;
  source_content_sha256?: string;
  dedupe_key?: string;
  sha256: string;
  status: QuarantineStatus;
  postpone_count: number;
  requarantine_count: number;
  // Times of the first hold and of the repeats, oldest first. The router keeps the latest 20.
  occurrences?: string[];
  encrypted_bytes?: number;
  expires_at?: string;
  bank_id?: string;
  audit_summary?: string;
  // Result of the last scan with the current rules; the queue sends null when there is none.
  reevaluation?: QuarantineReevaluation | null;
}

// Stored result of a scan with the current rules: rule names only, no matched text.
export interface QuarantineReevaluation {
  would_pass: boolean;
  evaluated_at: string;
  sha256: string;
  scanner_policy: string;
  findings: Array<{ matched: string; reason: string }>;
}

export interface QuarantineQueueResponse {
  items: QuarantineItemSummary[];
  total: number;
}

export interface WrapProviderMetadata {
  name: string;
  version: number;
}

// One RSA-OAEP wrap of the item DEK in a version 2 (multi-recipient) envelope.
// key_id is the lowercase hex SHA-256 of the recipient's DER SubjectPublicKeyInfo.
export interface RecipientWrappedKey {
  key_id: string;
  wrapped_key_b64: string;
}

// One ML-KEM-768 recipient of a version 3 envelope. key_id is the lowercase hex
// SHA-256 of the raw encapsulation key. wrapped_key_b64 is the wrapped share.
export interface PqWrappedKey {
  key_id: string;
  kem_ct_b64: string;
  wrapped_key_b64: string;
}

// Version 1 envelopes carry wrapped_key_b64; version 2 envelopes carry wrapped_keys.
// Version 3 envelopes carry pq_wrapped_keys, and wrapped_keys only in the hybrid key wrap.
export interface EncryptionMetadata {
  algorithm: string;
  key_wrap: string;
  aad?: string;
  wrapped_key_b64?: string;
  wrapped_keys?: RecipientWrappedKey[];
  pq_wrapped_keys?: PqWrappedKey[];
  iv_b64: string;
  tag_b64: string;
  provider?: WrapProviderMetadata;
}

export interface EncryptedQuarantineEnvelope {
  version: number;
  quarantine_id: string;
  created_at: string;
  reason: ReviewReason;
  writer_id?: string;
  source?: string;
  sha256: string;
  encryption: EncryptionMetadata;
  ciphertext_b64: string;
}

export interface QuarantineItemResponse {
  record: QuarantineItemSummary;
  encrypted: EncryptedQuarantineEnvelope;
}

// A scan finding stored inside the encrypted object. Excerpts come from normalized text.
export interface QuarantineScanFinding {
  rule: string;
  category: string;
  // RFC 6901 pointer into payload, when the scanner knows the field.
  path?: string;
  excerpts: string[];
}

export interface DecryptedQuarantineObject {
  quarantine_id: string;
  created_at: string;
  reason: ReviewReason;
  writer_id?: string;
  source?: string;
  payload: unknown;
  scan_findings?: QuarantineScanFinding[];
}

export interface ReevaluateResponse {
  reevaluated: true;
  quarantine_id: string;
  would_pass: boolean;
  reevaluation: QuarantineReevaluation;
  // Current findings with matched text; the router does not store them.
  scan_findings: QuarantineScanFinding[];
}

export interface MaskReplacement {
  // JSON pointer of the text field in the retain body.
  path: string;
  label: string;
  length: number;
  // Masked text around the value.
  before: string;
  after: string;
}

export interface MaskPreviewResponse {
  quarantine_id: string;
  would_pass: boolean;
  masked_sha256: string;
  counts: Record<string, number>;
  replacements: MaskReplacement[];
  remaining_findings: QuarantineScanFinding[];
}

// One item of a bulk action, with the version the reviewer saw.
export interface BulkItemSnapshot {
  quarantine_id: string;
  expected_sha256: string;
  expected_updated_at: string;
}

export interface BulkApproveItem extends BulkItemSnapshot {
  decrypted: DecryptedQuarantineObject;
  // Recipient key id that decrypted a version 2 envelope.
  key_id?: string;
}

export type BulkItemResult =
  | { quarantine_id: string; ok: true; result: Record<string, unknown> }
  | { quarantine_id: string; ok: false; status: number; error: string; message: string };

export interface BulkReviewResponse {
  bulk: true;
  action: "approve" | "reject" | "postpone";
  total: number;
  succeeded: number;
  failed: number;
  results: BulkItemResult[];
}

export interface QuarantineBankStats {
  bank_id: string;
  total_items: number;
  pending_items: number;
  postponed_items: number;
  encrypted_bytes: number;
}

export type CapacityBucket = "write" | "read" | "security";

export interface QuarantineBucketUsage {
  bucket: CapacityBucket;
  pending_items: number;
  max_pending_items: number;
}

export interface QuarantinePrincipalUsage {
  bucket: "write" | "read";
  principal_id?: string;
  unknown_writer?: true;
  pending_items: number;
  limit?: number;
}

export interface QuarantineCapacity {
  buckets: QuarantineBucketUsage[];
  max_pending_items_per_writer: number;
  max_pending_reads_per_principal: number;
  unknown_writer_reserve: number;
  security_event_identities: number;
  security_event_identity_limit: number;
  principals: QuarantinePrincipalUsage[];
}

export interface QuarantinePrincipalNearCap {
  bucket: "write" | "read";
  principal_id?: string;
  unknown_writer?: true;
  pending_items: number;
  limit: number;
  // The router rejects new items of this principal.
  at_cap: boolean;
}

// Conditions that need attention before the router rejects or expires items.
export interface QuarantineWarnings {
  pending_cap_warning_percent: number;
  principals_near_cap: QuarantinePrincipalNearCap[];
  expiry_warning_days: number;
  expiring_items: number;
  expiring_by_bucket: Record<CapacityBucket, number>;
  next_expiry_at?: string;
}

export interface QuarantineStats {
  total_items: number;
  pending_items: number;
  postponed_items: number;
  review_side_effect_started_items: number;
  review_side_effect_completed_items: number;
  reviewed_allowed_items: number;
  reviewed_blocked_items: number;
  superseded_items: number;
  encrypted_bytes: number;
  event_count: number;
  banks: QuarantineBankStats[];
  // Present for admin-token sessions only.
  capacity?: QuarantineCapacity;
  // Present for admin-token and console sessions only.
  warnings?: QuarantineWarnings;
}

export type ReconcileAction = "confirmed_applied" | "confirmed_not_applied";

export interface ReconcileRequest {
  action: ReconcileAction;
  decision?: "approve" | "reject";
  expected_sha256: string;
  expected_updated_at: string;
}

export interface ReconcileResponse {
  reconciled: boolean;
  action: ReconcileAction;
  quarantine_id: string;
  status: "approved" | "postponed" | "reviewed_blocked";
}

export interface CleanupRequest {
  scope?: "pending" | "all";
  reasons?: ReviewReason[];
  older_than?: string;
  dry_run?: boolean;
  expected_count?: number;
}

export interface CleanupResponse {
  dry_run: boolean;
  count: number;
  encrypted_bytes: number;
  // Only a preview has the two lists.
  by_reason?: { reason: ReviewReason; count: number }[];
  by_writer?: { writer_id: string | null; count: number }[];
}

export interface RouterError {
  error: string;
  message?: string;
}

export interface LivenessResponse {
  status: "alive";
}

// Knowledge intake (#1026): documents that contributors upload for a source bank.
export const INTAKE_STATUSES = [
  "received",
  "converting",
  "pending_review",
  "approved",
  "publishing",
  "published",
  "failed",
  "rejected",
  "removed",
  "stopping",
  "removing",
  "superseded",
] as const;

export type IntakeStatus = (typeof INTAKE_STATUSES)[number];

export type IntakeActionName = "approve" | "reject" | "remove";

// A finding of the reference scan. It holds no document text.
export interface IntakeFinding {
  rule: string;
  category: string;
  detector: string | null;
  blocking: boolean;
  // Null for the title or the whole file.
  chunk: number | null;
  // The page of the chunk. Not on a finding of the title, the whole file or the translation.
  page?: number;
  // Only on a duplicate_text finding: the document of the same bank with the same text.
  match?: IntakeMatch;
  // True for a finding on the translation. The chunk is then a chunk of that text.
  translation?: boolean;
}

export interface IntakeMatch {
  document_id: string;
  title: string;
  status: IntakeStatus;
  // Percent. With `exact`, the two texts have the same words in the same sequence.
  similarity: number;
  exact: boolean;
}

// `published` means that Hindsight accepted each batch. `done` means that it finished them.
export interface IntakeRetain {
  total: number;
  // The batches that Hindsight accepted.
  sent: number;
  // Finished operations, also the failed ones.
  completed: number;
  failed: number;
  done: boolean;
  retained_at: string | null;
}

export interface IntakeDocument {
  document_id: string;
  source_id: string;
  // The key ID of the contributor, or "librarian" for a pulled document.
  contributor: string;
  file_sha256: string;
  // A pull source can bring HTML pages.
  format: "txt" | "md" | "pdf" | "epub" | "html";
  title: string;
  // From the file, or from an edit.
  author?: string | null;
  // The shelf of the document in its bank, or null for no shelf.
  shelf?: string | null;
  // Null before the conversion.
  pages?: number | null;
  // Null when the router no longer has the source.
  bank?: string | null;
  size: number;
  edition_of: string | null;
  supersedes: string | null;
  status: IntakeStatus;
  // Only while Hindsight works on the retain operations of the document, and after that.
  retain?: IntakeRetain | null;
  received_at: string;
  updated_at: string;
  chunks: number | null;
  // The language code that the translation model gave, or null without one.
  language?: string | null;
  // The number of chunks of the translation, or null without one.
  translation_chunks?: number | null;
  // The language code of the translation, or null without one.
  translation_language?: string | null;
  // Hidden characters that the router removed from the converted text.
  hidden_characters_removed?: number;
  // Why the conversion failed.
  error: string | null;
  findings: IntakeFinding[];
  blocking: boolean;
}

export interface IntakeDocumentList {
  items: IntakeDocument[];
  // Also counts the documents over the limit of the list.
  total: number;
  // The removals that the router has not completed.
  removing?: number;
  // The shelves of each source.
  shelves?: Record<string, string[]>;
}

// Rejected, removed, and superseded documents have no preview.
export interface IntakeDocumentDetail extends IntakeDocument {
  preview?: string;
  // The headings of the document.
  contents?: { title: string; page: number }[];
  excerpts?: { chunk: number; text: string }[];
  // The translation that the bank gets, when the document has one.
  translation_preview?: string;
  translation_excerpts?: { chunk: number; text: string }[];
  preview_error?: string;
}

export interface IntakeActionResult {
  document_id: string;
  status: "approved" | "rejected" | "removing";
}

export interface IntakePage {
  page: number;
  text: string;
}

// A field that is absent stays the same.
export interface IntakeEdit {
  title?: string;
  author?: string | null;
  shelf?: string | null;
}

export type IntakeBulkAction = "approve" | "remove";

export interface IntakeBulkItem {
  document_id: string;
  // The file that the reviewer saw.
  expected_sha256: string;
}

export interface IntakeBulkResult {
  action: IntakeBulkAction;
  total: number;
  succeeded: number;
  failed: number;
  results: { document_id: string; ok: boolean; status?: string; error?: string; message?: string }[];
}

// Pull sources (#1028): the librarian fetches web pages or a git tree on a schedule.
export type IntakeSyncOutcome = "ok" | "partial" | "failed";

export interface IntakeSyncCounts {
  listed: number;
  added: number;
  updated: number;
  unchanged: number;
  removed: number;
  failed: number;
}

export interface IntakePullSource {
  source_id: string;
  adapter: "web" | "git";
  bank: string;
  // A five-field cron expression in UTC.
  schedule: string;
  running: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  // Null until the first run ends.
  last_outcome: IntakeSyncOutcome | null;
  last_error: string | null;
  last_counts: IntakeSyncCounts | null;
  // Pulled documents that wait for review.
  held: number;
}

export interface IntakePullSourceList {
  items: IntakePullSource[];
}

export interface IntakeSyncResult {
  source_id: string;
  status: "scheduled";
}

// Connectors (#1027): the live token families of the public edge. One approval starts one family.
export interface ConnectorFamily {
  family_id: string;
  client_id: string;
  // The name that the client registered: text from the client.
  client_name: string;
  principal: string;
  scopes: ("memory.read" | "memory.write")[];
  created_at_ms: number;
  expires_at_ms: number;
  first_used_at_ms: number | null;
}

export interface ConnectorList {
  items: ConnectorFamily[];
}

export interface ConnectorRevoked {
  family_id: string;
  status: "revoked";
}

export interface ConnectorsRevoked {
  revoked: number;
}

// Agent principals of the router database (#1246). A one-time code enrols each one.
export type EnrolledPrincipalState = "pending" | "active" | "suspended" | "revoked";

export interface EnrolledPrincipal {
  principal_id: string;
  role: string;
  // False when the configuration no longer has the role: the agent cannot sign in.
  role_known: boolean;
  state: EnrolledPrincipalState;
  created_by: string;
  created_at_ms: number;
  updated_at_ms: number;
  // The live key, or null before the first enrolment and after a revocation.
  key_id: string | null;
  // The end of the life of an unused enrolment code, or null without one.
  code_expires_at_ms: number | null;
}

export interface EnrolledPrincipalList {
  items: EnrolledPrincipal[];
  roles: string[];
}

// The code is in this one answer. The router keeps only its digest.
export interface EnrolmentCode {
  principal_id: string;
  enrolment_code: string;
  expires_at_ms: number;
}

export interface EnrolledPrincipalChanged {
  principal_id: string;
  state: EnrolledPrincipalState;
}

// A contributor key of knowledge intake (#1175). The router sends no public key.
export type IntakeContributorState = "active" | "expiring" | "expired" | "revoked";

export type IntakeContributorAction = "renew" | "revoke";

export interface IntakeContributor {
  key_id: string;
  display_name: string | null;
  sources: string[];
  // "file": a key of the source file. The console cannot change it.
  origin: "database" | "file";
  state: IntakeContributorState;
  created_at: string | null;
  // Null only for a file key without an expiry.
  expires_at: string | null;
  revoked_at: string | null;
  last_upload_at: string | null;
  uploads: number;
}

export interface IntakeContributorList {
  items: IntakeContributor[];
  // The upload sources that an invite can name.
  upload_sources?: string[];
}

export interface IntakeUploadFields {
  title?: string;
  metadata?: Record<string, string>;
}

export interface IntakeUploadResult {
  document_id: string;
  status: IntakeStatus;
  edition_of?: string;
  supersedes?: string;
}

// The invite string appears in this response only: the router keeps a hash of its token.
export interface IntakeInvite {
  invite_id: string;
  invite: string;
  expires_at: string;
}

export interface IntakeContributorResult {
  key_id: string;
  expires_at?: string;
  revoked_at?: string;
}
