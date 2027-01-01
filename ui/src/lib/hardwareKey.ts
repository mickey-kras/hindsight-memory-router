// Hardware-key console mode: WebAuthn login, per-action step-up, and key
// enrollment. The browser calls navigator.credentials directly; the router
// verifies every assertion and binds each step-up to one action.

import type { AdminSession } from "./api";
import { ApiError, sendJson } from "./http";
import type { BulkItemSnapshot, IntakeBulkItem } from "./types";

const CONSOLE = "/auth/console";
const SESSION_TOKEN_RE = /^mrhk_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$/;
const CREDENTIAL_REF_RE = /^[0-9a-f]{64}$/;
const EXCEPTION_ID_RE = /^[0-9a-f-]{36}$/;

export interface HardwareSession {
  readonly kind: "hardware";
  readonly token: string;
  readonly expiresAt: string;
  // Reference (SHA-256 of the credential id) of the key that signed in.
  readonly credential: string;
  readonly postponeStepUp: boolean;
}

export interface ConsoleMode {
  readonly hardwareKeyMode: boolean;
  readonly postponeStepUp: boolean;
}

export interface EnrolledKey {
  readonly credential: string;
  readonly label: string;
  readonly created_at: string;
  readonly last_used_at: string | null;
}

export type StepUpRequest =
  | {
      readonly action: "approve" | "reject" | "postpone";
      readonly quarantine_id: string;
      readonly expected_sha256: string;
    }
  // A masked approval also names the masked text that the reviewer saw.
  | {
      readonly action: "approve_masked";
      readonly quarantine_id: string;
      readonly expected_sha256: string;
      readonly masked_sha256: string;
    }
  | {
      readonly action: "reconcile";
      readonly quarantine_id: string;
      readonly expected_sha256: string;
      readonly reconcile_action: string;
      readonly decision?: string;
    }
  // One confirmation for one action on a fixed set of item versions.
  | { readonly action: "bulk_approve" | "bulk_reject" | "bulk_postpone"; readonly items: readonly BulkItemSnapshot[] }
  | { readonly action: "cleanup"; readonly cleanup: Record<string, unknown> }
  | { readonly action: "enroll_key"; readonly credential_id: string }
  | { readonly action: "remove_key"; readonly credential: string }
  // The security key with this reference gets the decrypt recipient with this key id.
  | { readonly action: "enable_decrypt"; readonly credential: string; readonly key_id: string }
  // The same fields as the exception request that the touch confirms.
  | ({ readonly action: "create_exception" } & ExceptionRequest)
  | { readonly action: "revoke_exception"; readonly exception_id: string }
  // An intake document action names the document and the file SHA-256 that the reviewer saw.
  | {
      readonly action: "intake_approve" | "intake_reject" | "intake_remove";
      readonly document_id: string;
      readonly expected_sha256: string;
      // The matched document that an approval replaces.
      readonly replaces?: string;
    }
  // One confirmation for one action on a fixed set of documents.
  | { readonly action: "intake_bulk_approve" | "intake_bulk_remove"; readonly items: readonly IntakeBulkItem[] }
  // A contributor action names the key ID of the contributor.
  | { readonly action: "intake_contributor_renew" | "intake_contributor_revoke"; readonly contributor: string }
  // An invite names the display name and the sources: the key does not exist yet.
  | { readonly action: "intake_contributor_invite"; readonly display_name: string; readonly sources: readonly string[] }
  // An operator upload names the source and the digest of the file.
  | { readonly action: "intake_upload"; readonly source_id: string; readonly expected_sha256: string }
  // A connector revocation names the token family; the kill switch names nothing.
  | { readonly action: "connector_revoke"; readonly family_id: string }
  | { readonly action: "connector_revoke_all" }
  // A new agent names its ID and its role; each other agent action names the ID.
  | { readonly action: "principal_create"; readonly principal_id: string; readonly role: string }
  | {
      readonly action: "principal_code" | "principal_suspend" | "principal_resume" | "principal_revoke";
      readonly principal_id: string;
    };

// Only these finding categories take a scoped exception; credentials never do.
export const WAIVABLE_CATEGORIES: ReadonlySet<string> = new Set(["prompt_injection", "permission_rewrite"]);

export interface ExceptionRequest {
  readonly quarantine_id: string;
  readonly category: string;
  readonly rule: string;
  readonly excerpt: string;
  readonly bank_scoped: boolean;
  readonly expires_in_days: number;
  readonly max_uses: number;
}

// The router keeps the SHA-256 of the excerpt, so a listed exception has no excerpt.
export interface FindingException {
  readonly exception_id: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly writer_id: string;
  readonly bank_id: string | null;
  readonly category: string;
  readonly rule: string;
  readonly max_uses: number;
  readonly uses: number;
  readonly created_by: string;
  readonly source_quarantine_id: string;
  readonly revoked_at: string | null;
  readonly revoked_by: string | null;
}

export interface StepUpProof {
  readonly challenge_id: string;
  readonly credential: Record<string, unknown>;
}

interface CeremonyOptions {
  readonly challenge_id: string;
  readonly public_key: Record<string, unknown>;
}

interface DescriptorJson {
  readonly id: string;
  readonly type: "public-key";
  readonly transports?: AuthenticatorTransport[];
}

export class HardwareKeyError extends Error {
  constructor(
    public readonly code: "hardware_key_unsupported" | "hardware_key_cancelled" | "hardware_key_failed",
    message: string,
  ) {
    super(message);
  }
}

export function isHardwareSession(session: AdminSession | null): session is HardwareSession {
  return typeof session === "object" && session !== null && "kind" in session && session.kind === "hardware";
}

export function bytesToBase64url(value: ArrayBuffer | Uint8Array): string {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCodePoint(byte);
  const encoded = btoa(binary).replaceAll("+", "-").replaceAll("/", "_");
  // "=" only appears as trailing padding in base64 output.
  const padding = encoded.indexOf("=");
  return padding === -1 ? encoded : encoded.slice(0, padding);
}

export function base64urlToBytes(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new HardwareKeyError("hardware_key_failed", "invalid base64url value");
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.codePointAt(index) ?? 0;
  return bytes;
}

function bearer(session: HardwareSession): string {
  return `Bearer ${session.token}`;
}

function post(body: unknown): RequestInit {
  return { method: "POST", body: JSON.stringify(body), cache: "no-store" };
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HardwareKeyError("hardware_key_failed", "invalid router ceremony options");
  }
  return value as Record<string, unknown>;
}

function ceremony(value: unknown): CeremonyOptions {
  const options = record(value);
  if (typeof options.challenge_id !== "string") {
    throw new HardwareKeyError("hardware_key_failed", "invalid router ceremony options");
  }
  return { challenge_id: options.challenge_id, public_key: record(options.public_key) };
}

function descriptors(value: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new HardwareKeyError("hardware_key_failed", "invalid credential list");
  return (value as DescriptorJson[]).map((entry) => ({
    type: "public-key",
    id: base64urlToBytes(entry.id),
    ...(entry.transports ? { transports: entry.transports } : {}),
  }));
}

function challengeOf(options: Record<string, unknown>): Uint8Array<ArrayBuffer> {
  if (typeof options.challenge !== "string") throw new HardwareKeyError("hardware_key_failed", "missing challenge");
  return base64urlToBytes(options.challenge);
}

export function requestOptions(options: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  return {
    challenge: challengeOf(options),
    ...(typeof options.timeout === "number" ? { timeout: options.timeout } : {}),
    ...(typeof options.rpId === "string" ? { rpId: options.rpId } : {}),
    allowCredentials: descriptors(options.allowCredentials) ?? [],
    userVerification: "required",
  };
}

export function creationOptions(options: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const user = record(options.user);
  if (typeof user.id !== "string" || typeof user.name !== "string") {
    throw new HardwareKeyError("hardware_key_failed", "invalid enrollment user");
  }
  const rp = record(options.rp);
  if (typeof rp.name !== "string" || (rp.id !== undefined && typeof rp.id !== "string")) {
    throw new HardwareKeyError("hardware_key_failed", "invalid relying party");
  }
  const selection = record(options.authenticatorSelection ?? {});
  return {
    rp: typeof rp.id === "string" ? { id: rp.id, name: rp.name } : { name: rp.name },
    user: {
      id: base64urlToBytes(user.id),
      name: user.name,
      displayName: typeof user.displayName === "string" ? user.displayName : user.name,
    },
    challenge: challengeOf(options),
    pubKeyCredParams: options.pubKeyCredParams as PublicKeyCredentialParameters[],
    ...(typeof options.timeout === "number" ? { timeout: options.timeout } : {}),
    excludeCredentials: descriptors(options.excludeCredentials) ?? [],
    authenticatorSelection: {
      ...(typeof selection.residentKey === "string" ? { residentKey: selection.residentKey as ResidentKeyRequirement } : {}),
      userVerification: "required",
    },
    attestation: "none",
  };
}

function webauthn(): CredentialsContainer {
  if (typeof navigator === "undefined" || !navigator.credentials || typeof PublicKeyCredential === "undefined") {
    throw new HardwareKeyError(
      "hardware_key_unsupported",
      "this browser has no WebAuthn support; open the console over HTTPS in a current browser",
    );
  }
  return navigator.credentials;
}

async function ceremonyCall<T>(run: () => Promise<Credential | null>): Promise<T> {
  let credential: Credential | null;
  try {
    credential = await run();
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      throw new HardwareKeyError("hardware_key_cancelled", "the security key prompt was cancelled or timed out");
    }
    throw new HardwareKeyError("hardware_key_failed", "the security key did not complete the request");
  }
  if (!(credential instanceof PublicKeyCredential)) {
    throw new HardwareKeyError("hardware_key_failed", "the security key returned no credential");
  }
  return credential as T;
}

export function assertionJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64url(response.clientDataJSON),
      authenticatorData: bytesToBase64url(response.authenticatorData),
      signature: bytesToBase64url(response.signature),
      ...(response.userHandle ? { userHandle: bytesToBase64url(response.userHandle) } : {}),
    },
    clientExtensionResults: {},
  };
}

export function registrationJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAttestationResponse;
  const publicKey = typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
  return {
    id: credential.id,
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64url(response.clientDataJSON),
      attestationObject: bytesToBase64url(response.attestationObject),
      ...(publicKey ? { publicKey: bytesToBase64url(publicKey) } : {}),
    },
    clientExtensionResults: {},
  };
}

async function assert(options: CeremonyOptions): Promise<StepUpProof> {
  const container = webauthn();
  const credential = await ceremonyCall<PublicKeyCredential>(() =>
    container.get({ publicKey: requestOptions(options.public_key) }),
  );
  return { challenge_id: options.challenge_id, credential: assertionJson(credential) };
}

// Asks the router whether the console runs in hardware-key mode. Null means that the
// router has no console routes, so the mode is off. Any other failure throws: an
// unknown mode must not open the token form or end a security key session.
export async function probeConsoleMode(): Promise<ConsoleMode | null> {
  let answer: unknown;
  try {
    answer = await sendJson<unknown>(`${CONSOLE}/mode`, null, { cache: "no-store" });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  const body = record(answer);
  if (typeof body.hardware_key_mode !== "boolean" || typeof body.postpone_step_up !== "boolean") {
    throw new TypeError("the router gave no console mode");
  }
  return { hardwareKeyMode: body.hardware_key_mode, postponeStepUp: body.postpone_step_up };
}

export async function signInWithKey(mode: ConsoleMode): Promise<HardwareSession> {
  webauthn();
  const options = ceremony(await sendJson<unknown>(`${CONSOLE}/login/options`, null, post({})));
  const proof = await assert(options);
  const body = record(await sendJson<unknown>(`${CONSOLE}/login`, null, post(proof)));
  if (
    typeof body.token !== "string" ||
    !SESSION_TOKEN_RE.test(body.token) ||
    typeof body.expires_at !== "string" ||
    typeof body.credential !== "string" ||
    !CREDENTIAL_REF_RE.test(body.credential)
  ) {
    throw new HardwareKeyError("hardware_key_failed", "invalid router login response");
  }
  return {
    kind: "hardware",
    token: body.token,
    expiresAt: body.expires_at,
    credential: body.credential,
    postponeStepUp: mode.postponeStepUp,
  };
}

// The end time of the session now. A confirmed action starts the session
// lifetime again on the router, so this time can be later than at sign-in.
export async function fetchSessionExpiry(session: HardwareSession): Promise<string> {
  const body = record(await sendJson<unknown>(`${CONSOLE}/session`, bearer(session), { cache: "no-store" }));
  if (typeof body.expires_at !== "string" || Number.isNaN(Date.parse(body.expires_at))) {
    throw new HardwareKeyError("hardware_key_failed", "invalid router session response");
  }
  return body.expires_at;
}

export async function signOut(session: HardwareSession): Promise<void> {
  await sendJson<unknown>(`${CONSOLE}/logout`, bearer(session), post({}));
}

// One fresh touch and PIN for one action; the router binds the challenge to it.
export async function confirmWithKey(session: HardwareSession, request: StepUpRequest): Promise<StepUpProof> {
  webauthn();
  const options = ceremony(await sendJson<unknown>(`${CONSOLE}/step-up/options`, bearer(session), post(request)));
  return assert(options);
}

export function hardwareSessionLapsed(session: HardwareSession, now = Date.now()): boolean {
  const expires = Date.parse(session.expiresAt);
  return Number.isNaN(expires) || expires <= now;
}

function credentialsAuthorization(session: AdminSession, scope: "read" | "review"): string {
  if (isHardwareSession(session)) return bearer(session);
  if (session === "host") throw new ApiError(0, "token_missing", "host sessions cannot manage security keys");
  const token = session[scope];
  if (!token) throw new ApiError(0, "token_missing", `no ${scope} token configured`);
  return `Bearer ${token}`;
}

export async function listKeys(session: AdminSession): Promise<EnrolledKey[]> {
  const body = record(
    await sendJson<unknown>(`${CONSOLE}/credentials`, credentialsAuthorization(session, "read"), { cache: "no-store" }),
  );
  if (!Array.isArray(body.credentials)) throw new HardwareKeyError("hardware_key_failed", "invalid key list");
  return body.credentials as EnrolledKey[];
}

// Registers a new key. With the mode on, an enrolled key confirms the enrollment.
export async function enrollKey(session: AdminSession, label: string): Promise<EnrolledKey> {
  const container = webauthn();
  const authorization = credentialsAuthorization(session, "review");
  const options = ceremony(
    await sendJson<unknown>(`${CONSOLE}/credentials/options`, authorization, post({ label })),
  );
  const created = await ceremonyCall<PublicKeyCredential>(() =>
    container.create({ publicKey: creationOptions(options.public_key) }),
  );
  const credential = registrationJson(created);
  const step_up = isHardwareSession(session)
    ? await confirmWithKey(session, { action: "enroll_key", credential_id: String(credential.rawId) })
    : undefined;
  return sendJson<EnrolledKey>(
    `${CONSOLE}/credentials`,
    authorization,
    post({ label, challenge_id: options.challenge_id, credential, ...(step_up ? { step_up } : {}) }),
  );
}

export async function removeKey(session: AdminSession, credential: string): Promise<void> {
  if (!CREDENTIAL_REF_RE.test(credential)) throw new HardwareKeyError("hardware_key_failed", "invalid key reference");
  const authorization = credentialsAuthorization(session, "review");
  const step_up = isHardwareSession(session)
    ? await confirmWithKey(session, { action: "remove_key", credential })
    : undefined;
  await sendJson<unknown>(
    `${CONSOLE}/credentials/${credential}/remove`,
    authorization,
    post(step_up ? { step_up } : {}),
  );
}

export async function listExceptions(session: AdminSession): Promise<FindingException[]> {
  const body = record(
    await sendJson<unknown>(`${CONSOLE}/exceptions`, credentialsAuthorization(session, "read"), { cache: "no-store" }),
  );
  if (!Array.isArray(body.exceptions)) throw new HardwareKeyError("hardware_key_failed", "invalid exception list");
  return body.exceptions as FindingException[];
}

// Creates a scoped exception. With the mode on, a touch confirms the same fields.
export async function createException(session: AdminSession, request: ExceptionRequest): Promise<FindingException> {
  const authorization = credentialsAuthorization(session, "review");
  const step_up = isHardwareSession(session)
    ? await confirmWithKey(session, { action: "create_exception", ...request })
    : undefined;
  return sendJson<FindingException>(`${CONSOLE}/exceptions`, authorization, post(step_up ? { ...request, step_up } : request));
}

export async function revokeException(session: AdminSession, exceptionId: string): Promise<FindingException> {
  if (!EXCEPTION_ID_RE.test(exceptionId)) throw new HardwareKeyError("hardware_key_failed", "invalid exception id");
  const authorization = credentialsAuthorization(session, "review");
  const step_up = isHardwareSession(session)
    ? await confirmWithKey(session, { action: "revoke_exception", exception_id: exceptionId })
    : undefined;
  return sendJson<FindingException>(`${CONSOLE}/exceptions/${exceptionId}/revoke`, authorization, post(step_up ? { step_up } : {}));
}
