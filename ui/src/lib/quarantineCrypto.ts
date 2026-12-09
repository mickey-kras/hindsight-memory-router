// Client-side quarantine decryption, mirroring memory_router/envelope.py.
// Key material enters the browser only as a non-extractable CryptoKey.

import { canonicalJson, sha256Hex } from "./jcs";
import {
  HYBRID_KEY_WRAP,
  PQ_CIPHERTEXT_BYTES,
  PQ_ENVELOPE_VERSION,
  PQ_ONLY_KEY_WRAP,
  PQ_WRAPPED_SHARE_BYTES,
  deriveItemKey,
  openPqShare,
} from "./pqWrap";
import { REASONS } from "./types";
import type {
  DecryptedQuarantineObject,
  EncryptedQuarantineEnvelope,
  PqWrappedKey,
  QuarantineScanFinding,
  RecipientWrappedKey,
  ReviewReason,
} from "./types";

const AAD_FORMAT = "metadata-v1";
const PKCS8_LABEL = "PRIVATE KEY";
const QUARANTINE_ID_RE = /^q_[0-9A-Za-z]+_[0-9a-f]{16}$/;
const KEY_WRAP_TOKEN_RE = /^[A-Za-z0-9._-]{1,64}$/;
const INVALID_WRAP_PROVIDER = "invalid quarantine key wrap provider";
// Mirrors memory_router/envelope.py: version 2 envelopes wrap the DEK once per recipient.
const RECIPIENT_ENVELOPE_VERSION = 2;
const MAX_QUARANTINE_RECIPIENTS = 8;
const RECIPIENT_KEY_ID_RE = /^[0-9a-f]{64}$/;
const INVALID_RECIPIENTS = "invalid quarantine recipient wrapped keys";
const UNSUPPORTED_KEY_WRAP = "unsupported quarantine key wrapping algorithm";
const INVALID_PQ_RECIPIENTS = "invalid quarantine ML-KEM recipient wrapped keys";
const PQ_ENTRY_SIZES = { kem_ct_b64: PQ_CIPHERTEXT_BYTES, wrapped_key_b64: PQ_WRAPPED_SHARE_BYTES } as const;
const INVALID_KEY_DER = "not a valid RSA decryption key (PKCS8 PEM expected)";
// DER AlgorithmIdentifier { rsaEncryption, NULL }, as in every RSA SubjectPublicKeyInfo.
const RSA_ALGORITHM_IDENTIFIER = Uint8Array.from([
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
]);

export class DecryptError extends Error {}

function b64ToBytes(value: string, field: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new DecryptError(`${field} must be valid base64`);
  }
  // atob yields one Latin-1 character (code point 0-255) per decoded byte.
  return Uint8Array.from(atob(value), (char) => char.codePointAt(0) ?? 0);
}

function pkcs8Der(pem: string): Uint8Array {
  const header = `-----BEGIN ${PKCS8_LABEL}-----`;
  const footer = `-----END ${PKCS8_LABEL}-----`;
  const body = pem
    .replace(header, "")
    .replace(footer, "")
    .replaceAll(/\s+/g, "");
  if (!pem.includes(header) || !pem.includes(footer) || !body || pem.includes("ENCRYPTED")) {
    throw new DecryptError("an unencrypted PKCS8 PEM decryption key is required");
  }
  return b64ToBytes(body, "decryption key");
}

interface DerNode {
  readonly offset: number; // first byte of the tag
  readonly start: number; // first content byte
  readonly end: number; // one past the last content byte
}

function readDer(der: Uint8Array, offset: number, limit: number, tag: number): DerNode {
  let length = der[offset + 1];
  if (der[offset] !== tag || length === undefined) throw new DecryptError(INVALID_KEY_DER);
  let start = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count < 1 || count > 4 || start + count > limit) throw new DecryptError(INVALID_KEY_DER);
    length = 0;
    for (const byte of der.subarray(start, start + count)) length = length * 256 + byte;
    start += count;
  }
  const end = start + length;
  if (end > limit) throw new DecryptError(INVALID_KEY_DER);
  return { offset, start, end };
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return [0x80 | bytes.length, ...bytes];
}

function derTlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const header = [tag, ...derLength(length)];
  const result = new Uint8Array(header.length + length);
  result.set(header);
  let position = header.length;
  for (const part of parts) {
    result.set(part, position);
    position += part.length;
  }
  return result;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

// Rebuild the DER SubjectPublicKeyInfo from the PKCS8 RSAPrivateKey modulus and
// public exponent. Only public values are read; no private component is copied.
function rsaSubjectPublicKeyInfo(der: Uint8Array): Uint8Array {
  const SEQUENCE = 0x30;
  const INTEGER = 0x02;
  const info = readDer(der, 0, der.length, SEQUENCE);
  const version = readDer(der, info.start, info.end, INTEGER);
  const algorithm = readDer(der, version.end, info.end, SEQUENCE);
  if (!sameBytes(der.subarray(algorithm.offset, algorithm.end), RSA_ALGORITHM_IDENTIFIER)) {
    throw new DecryptError(INVALID_KEY_DER);
  }
  const privateKey = readDer(der, algorithm.end, info.end, 0x04);
  const rsaKey = readDer(der, privateKey.start, privateKey.end, SEQUENCE);
  const rsaVersion = readDer(der, rsaKey.start, rsaKey.end, INTEGER);
  const modulus = readDer(der, rsaVersion.end, rsaKey.end, INTEGER);
  const exponent = readDer(der, modulus.end, rsaKey.end, INTEGER);
  const rsaPublicKey = derTlv(
    SEQUENCE,
    der.subarray(modulus.offset, modulus.end),
    der.subarray(exponent.offset, exponent.end),
  );
  return derTlv(SEQUENCE, RSA_ALGORITHM_IDENTIFIER, derTlv(0x03, Uint8Array.of(0), rsaPublicKey));
}

// Recipient key id of a PKCS8 PEM decryption key: lowercase hex SHA-256 of the
// DER SubjectPublicKeyInfo, matching memory_router.envelope.recipient_key_id.
export async function recipientKeyIdFromPem(pem: string): Promise<string> {
  const spki = rsaSubjectPublicKeyInfo(pkcs8Der(pem));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki.buffer as ArrayBuffer));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export const HARDWARE_KEY_MODE_IMPORT_REFUSED =
  "hardware-key mode: the console does not import a pasted key; decrypt with the local review agent";

// Import a PKCS8 PEM decryption key as a non-extractable CryptoKey.
// Hardware-key mode refuses a pasted software key.
export async function importDecryptionKeyPem(pem: string, hardwareKeyMode = false): Promise<CryptoKey> {
  if (hardwareKeyMode) throw new DecryptError(HARDWARE_KEY_MODE_IMPORT_REFUSED);
  const der = pkcs8Der(pem);
  try {
    return await crypto.subtle.importKey(
      "pkcs8",
      der.buffer as ArrayBuffer,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt", "unwrapKey"],
    );
  } catch {
    throw new DecryptError("not a valid RSA decryption key (PKCS8 PEM expected)");
  }
}

function aad(envelope: EncryptedQuarantineEnvelope): Uint8Array {
  const enc = envelope.encryption;
  const aadObject: Record<string, unknown> = {
    version: envelope.version,
    quarantine_id: envelope.quarantine_id,
    created_at: envelope.created_at,
    reason: envelope.reason,
  };
  if (envelope.writer_id !== undefined) aadObject["writer_id"] = envelope.writer_id;
  if (envelope.source !== undefined) aadObject["source"] = envelope.source;
  aadObject["sha256"] = envelope.sha256;
  const aadEncryption: Record<string, unknown> = {
    algorithm: enc.algorithm,
    key_wrap: enc.key_wrap,
    aad: AAD_FORMAT,
    iv_b64: enc.iv_b64,
  };
  if (enc.wrapped_keys !== undefined) {
    aadEncryption["wrapped_keys"] = enc.wrapped_keys.map((entry) => ({
      key_id: entry.key_id,
      wrapped_key_b64: entry.wrapped_key_b64,
    }));
  } else if (enc.pq_wrapped_keys === undefined) {
    aadEncryption["wrapped_key_b64"] = enc.wrapped_key_b64;
  }
  if (enc.pq_wrapped_keys !== undefined) {
    aadEncryption["pq_wrapped_keys"] = enc.pq_wrapped_keys.map((entry) => ({
      key_id: entry.key_id,
      kem_ct_b64: entry.kem_ct_b64,
      wrapped_key_b64: entry.wrapped_key_b64,
    }));
  }
  if (enc.provider !== undefined) aadEncryption["provider"] = enc.provider;
  aadObject["encryption"] = aadEncryption;
  return new TextEncoder().encode(canonicalJson(aadObject));
}

const FINDING_KEYS = new Set(["rule", "category", "path", "excerpts"]);

// Mirrors validate_scan_findings: the digest covers scan_findings, so the
// object must keep them exactly; the shape check keeps the view safe.
function parseScanFindings(value: unknown): QuarantineScanFinding[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new DecryptError("scan_findings must be a non-empty array");
  }
  return value.map((entry: unknown) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new DecryptError("scan finding must be an object");
    }
    const finding = entry as Record<string, unknown>;
    const { rule, category, path, excerpts } = finding;
    if (
      Object.keys(finding).some((key) => !FINDING_KEYS.has(key)) ||
      typeof rule !== "string" ||
      typeof category !== "string" ||
      (path !== undefined && typeof path !== "string") ||
      !Array.isArray(excerpts) ||
      !excerpts.every((excerpt: unknown) => typeof excerpt === "string")
    ) {
      throw new DecryptError("invalid scan finding");
    }
    return { rule, category, ...(path === undefined ? {} : { path }), excerpts };
  });
}

function parseDecrypted(value: unknown): DecryptedQuarantineObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new DecryptError("decrypted quarantine object must be an object");
  }
  const obj = value as Record<string, unknown>;
  for (const key of ["quarantine_id", "created_at", "reason"] as const) {
    if (typeof obj[key] !== "string" || obj[key] === "") {
      throw new DecryptError(`${key} must be a non-empty string`);
    }
  }
  if (!REASONS.includes(obj["reason"] as ReviewReason)) {
    throw new DecryptError("invalid quarantine reason");
  }
  if (!("payload" in obj)) throw new DecryptError("decrypted quarantine payload is missing");
  for (const key of ["writer_id", "source"] as const) {
    if (key in obj && (typeof obj[key] !== "string" || obj[key] === "")) {
      throw new DecryptError(`${key} must be a non-empty string`);
    }
  }
  return {
    quarantine_id: obj["quarantine_id"] as string,
    created_at: obj["created_at"] as string,
    reason: obj["reason"] as ReviewReason,
    ...(obj["writer_id"] === undefined ? {} : { writer_id: obj["writer_id"] as string }),
    ...(obj["source"] === undefined ? {} : { source: obj["source"] as string }),
    payload: obj["payload"],
    ...("scan_findings" in obj ? { scan_findings: parseScanFindings(obj["scan_findings"]) } : {}),
  };
}

function canonicalDecrypted(value: DecryptedQuarantineObject): string {
  const result: Record<string, unknown> = {
    quarantine_id: value.quarantine_id,
    created_at: value.created_at,
    reason: value.reason,
  };
  if (value.writer_id !== undefined) result["writer_id"] = value.writer_id;
  if (value.source !== undefined) result["source"] = value.source;
  result["payload"] = value.payload;
  if (value.scan_findings !== undefined) result["scan_findings"] = value.scan_findings;
  return canonicalJson(result);
}

// Mirrors _validate_wrap_provider: a provider block declares a pluggable
// key-wrap and must be exactly {name, version} with a positive integer
// version. This package unwraps RSA-OAEP-SHA256 only, so any well-formed
// provider block is rejected in decryptEnvelope (the PEM-only path).
function validateWrapProvider(enc: EncryptedQuarantineEnvelope["encryption"]): void {
  // Python requires str: a numeric key_wrap must not regex-coerce into a match.
  if (typeof enc.key_wrap !== "string" || !KEY_WRAP_TOKEN_RE.test(enc.key_wrap)) {
    throw new DecryptError(UNSUPPORTED_KEY_WRAP);
  }
  const provider: unknown = enc.provider;
  if (typeof provider !== "object" || provider === null || Array.isArray(provider)) {
    throw new DecryptError(INVALID_WRAP_PROVIDER);
  }
  const keys = Object.keys(provider);
  if (keys.length !== 2 || !keys.includes("name") || !keys.includes("version")) {
    throw new DecryptError(INVALID_WRAP_PROVIDER);
  }
  const { name, version } = provider as Record<string, unknown>;
  if (typeof name !== "string" || !KEY_WRAP_TOKEN_RE.test(name)) {
    throw new DecryptError(INVALID_WRAP_PROVIDER);
  }
  // Python requires an int and rejects bool/float. JSON numbers cannot
  // distinguish 1 from 1.0; reject everything non-integral here.
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    throw new DecryptError(INVALID_WRAP_PROVIDER);
  }
}

// Mirrors _validate_recipients: native RSA-OAEP only, AAD bound, distinct key ids.
function validateRecipients(enc: EncryptedQuarantineEnvelope["encryption"]): void {
  if (enc.provider !== undefined || enc.wrapped_key_b64 !== undefined || enc.aad !== AAD_FORMAT) {
    throw new DecryptError(INVALID_RECIPIENTS);
  }
  const entries: unknown = enc.wrapped_keys;
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_QUARANTINE_RECIPIENTS) {
    throw new DecryptError(INVALID_RECIPIENTS);
  }
  const seen = new Set<string>();
  for (const entry of entries as unknown[]) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new DecryptError(INVALID_RECIPIENTS);
    }
    const keys = Object.keys(entry);
    if (keys.length !== 2 || !keys.includes("key_id") || !keys.includes("wrapped_key_b64")) {
      throw new DecryptError(INVALID_RECIPIENTS);
    }
    const { key_id: keyId, wrapped_key_b64: wrapped } = entry as Record<string, unknown>;
    if (typeof keyId !== "string" || !RECIPIENT_KEY_ID_RE.test(keyId) || seen.has(keyId)) {
      throw new DecryptError(INVALID_RECIPIENTS);
    }
    seen.add(keyId);
    if (typeof wrapped !== "string" || b64ToBytes(wrapped, "wrapped_key_b64").length === 0) {
      throw new DecryptError(INVALID_RECIPIENTS);
    }
  }
}

// Mirrors _validate_pq_recipients: native only; RSA recipients only in the hybrid key wrap.
function validatePqRecipients(enc: EncryptedQuarantineEnvelope["encryption"]): void {
  if (enc.key_wrap === HYBRID_KEY_WRAP) {
    validateRecipients(enc);
  } else if (
    enc.provider !== undefined ||
    enc.wrapped_key_b64 !== undefined ||
    enc.wrapped_keys !== undefined ||
    enc.aad !== AAD_FORMAT
  ) {
    throw new DecryptError(INVALID_PQ_RECIPIENTS);
  }
  const entries: unknown = enc.pq_wrapped_keys;
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_QUARANTINE_RECIPIENTS) {
    throw new DecryptError(INVALID_PQ_RECIPIENTS);
  }
  const seen = new Set<string>();
  for (const entry of entries as unknown[]) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry) || Object.keys(entry).length !== 3) {
      throw new DecryptError(INVALID_PQ_RECIPIENTS);
    }
    const fields = entry as Record<string, unknown>;
    const keyId = fields["key_id"];
    if (typeof keyId !== "string" || !RECIPIENT_KEY_ID_RE.test(keyId) || seen.has(keyId)) {
      throw new DecryptError(INVALID_PQ_RECIPIENTS);
    }
    seen.add(keyId);
    for (const [field, size] of Object.entries(PQ_ENTRY_SIZES)) {
      const value = fields[field];
      if (typeof value !== "string" || b64ToBytes(value, field).length !== size) {
        throw new DecryptError(INVALID_PQ_RECIPIENTS);
      }
    }
  }
}

// The ML-KEM recipient entry of a version 3 envelope for this key id.
export function pqWrapFor(envelope: EncryptedQuarantineEnvelope, keyId: string): PqWrappedKey {
  const match = envelope.encryption.pq_wrapped_keys?.find((entry) => entry.key_id === keyId);
  if (match === undefined) {
    throw new DecryptError(`this security key is not a recipient of this quarantine item (key id ${keyId})`);
  }
  return match;
}

// An unlocked ML-KEM-768 key of a security key.
export interface PqKey {
  readonly secretKey: Uint8Array;
  readonly keyId: string;
}

// The share that an ML-KEM key opens in a validated version 3 envelope.
export async function pqShareOf(envelope: EncryptedQuarantineEnvelope, key: PqKey): Promise<Uint8Array<ArrayBuffer>> {
  const entry = pqWrapFor(envelope, key.keyId);
  try {
    return await openPqShare(key.secretKey, entry);
  } catch {
    throw new DecryptError("the security key cannot open its share of this quarantine item");
  }
}

function selectWrappedKey(
  enc: EncryptedQuarantineEnvelope["encryption"],
  keyId: string | undefined,
): string {
  if (enc.wrapped_keys === undefined) {
    if (typeof enc.wrapped_key_b64 !== "string") {
      throw new DecryptError("wrapped_key_b64 must be valid base64");
    }
    return enc.wrapped_key_b64;
  }
  if (keyId === undefined) {
    throw new DecryptError("a recipient key id is required for a multi-recipient envelope");
  }
  const match: RecipientWrappedKey | undefined = enc.wrapped_keys.find(
    (entry) => entry.key_id === keyId,
  );
  if (match === undefined) {
    throw new DecryptError(
      `this decryption key is not a recipient of this quarantine item (key id ${keyId})`,
    );
  }
  return match.wrapped_key_b64;
}

function validateKeyWrap(envelope: EncryptedQuarantineEnvelope): void {
  const enc = envelope.encryption;
  if (envelope.version === PQ_ENVELOPE_VERSION) {
    if (enc.key_wrap !== HYBRID_KEY_WRAP && enc.key_wrap !== PQ_ONLY_KEY_WRAP) {
      throw new DecryptError(UNSUPPORTED_KEY_WRAP);
    }
  } else if (enc.provider !== undefined) {
    validateWrapProvider(enc);
  } else if (enc.key_wrap !== "RSA-OAEP-SHA256") {
    throw new DecryptError(UNSUPPORTED_KEY_WRAP);
  }
}

function validateEnvelopeRecipients(envelope: EncryptedQuarantineEnvelope): void {
  const enc = envelope.encryption;
  if (envelope.version === PQ_ENVELOPE_VERSION) {
    validatePqRecipients(enc);
  } else if (envelope.version === RECIPIENT_ENVELOPE_VERSION) {
    validateRecipients(enc);
  } else if (enc.wrapped_keys !== undefined) {
    throw new DecryptError(INVALID_RECIPIENTS);
  }
}

export function validateEnvelope(envelope: EncryptedQuarantineEnvelope): void {
  const enc = envelope.encryption;
  if (![1, RECIPIENT_ENVELOPE_VERSION, PQ_ENVELOPE_VERSION].includes(envelope.version)) {
    throw new DecryptError("unsupported quarantine envelope version");
  }
  if (enc.algorithm !== "AES-256-GCM") {
    throw new DecryptError("unsupported quarantine encryption algorithm");
  }
  validateKeyWrap(envelope);
  if (enc.aad !== undefined && enc.aad !== AAD_FORMAT) {
    throw new DecryptError("unsupported quarantine AAD format");
  }
  validateEnvelopeRecipients(envelope);
  if (!QUARANTINE_ID_RE.test(envelope.quarantine_id)) {
    throw new DecryptError("invalid quarantine_id");
  }
  if (!/^[0-9a-f]{64}$/.test(envelope.sha256)) {
    throw new DecryptError("invalid quarantine object digest");
  }
  if (b64ToBytes(enc.iv_b64, "iv_b64").length !== 12) {
    throw new DecryptError("invalid AES-GCM initialization vector length");
  }
  if (b64ToBytes(enc.tag_b64, "tag_b64").length !== 16) {
    throw new DecryptError("invalid AES-GCM authentication tag length");
  }
}

// Unwrap the RSA-wrapped key (or RSA share) of the envelope with the reviewer key.
async function unwrapRsaKey(
  enc: EncryptedQuarantineEnvelope["encryption"],
  privateKey: CryptoKey | null,
  keyId: string | undefined,
): Promise<ArrayBuffer> {
  if (privateKey === null) throw new DecryptError("an RSA decryption key is required");
  const wrappedKey = selectWrappedKey(enc, keyId);
  let aesKey: ArrayBuffer;
  try {
    aesKey = await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privateKey,
      b64ToBytes(wrappedKey, "wrapped_key_b64").buffer as ArrayBuffer,
    );
  } catch {
    throw new DecryptError("wrong decryption key for this quarantine envelope");
  }
  if (aesKey.byteLength !== 32) throw new DecryptError("invalid decrypted quarantine key length");
  return aesKey;
}

async function decryptPayload(envelope: EncryptedQuarantineEnvelope, key: CryptoKey): Promise<string> {
  const enc = envelope.encryption;
  const ciphertext = b64ToBytes(envelope.ciphertext_b64, "ciphertext_b64");
  const tag = b64ToBytes(enc.tag_b64, "tag_b64");
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext);
  combined.set(tag, ciphertext.length);
  try {
    const buffer = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: b64ToBytes(enc.iv_b64, "iv_b64").buffer as ArrayBuffer,
        additionalData: enc.aad === AAD_FORMAT ? (aad(envelope).buffer as ArrayBuffer) : undefined,
      },
      key,
      combined.buffer,
    );
    return new TextDecoder().decode(buffer);
  } catch {
    throw new DecryptError("quarantine decryption failed (integrity check)");
  }
}

function parseDecryptedJson(plaintext: string): DecryptedQuarantineObject {
  try {
    return parseDecrypted(JSON.parse(plaintext));
  } catch (error) {
    if (error instanceof DecryptError) throw error;
    throw new DecryptError("decrypted quarantine object is not valid JSON");
  }
}

function checkEnvelopeMetadata(parsed: DecryptedQuarantineObject, envelope: EncryptedQuarantineEnvelope): void {
  for (const field of ["quarantine_id", "created_at", "reason", "writer_id", "source"] as const) {
    if (parsed[field] !== envelope[field]) {
      throw new DecryptError("quarantine envelope metadata mismatch");
    }
  }
}

// Decrypt an envelope and verify it end to end, exactly like decrypt_envelope:
// unwrap the AES key, decrypt with AAD, check the plaintext digest, then check
// that decrypted metadata matches the envelope metadata. A multi-recipient
// (version 2) envelope needs the key's recipient id (recipientKeyIdFromPem) to
// pick its wrap; version 1 envelopes ignore it. A version 3 envelope also needs
// the ML-KEM key of a security key, and no RSA key in the ML-KEM-only key wrap.
export async function decryptEnvelope(
  envelope: EncryptedQuarantineEnvelope,
  privateKey: CryptoKey | null,
  keyId?: string,
  pqKey?: PqKey,
): Promise<DecryptedQuarantineObject> {
  validateEnvelope(envelope);
  const enc = envelope.encryption;
  if (enc.provider !== undefined) {
    // Fail closed like decrypt_envelope: provider-wrapped keys require the
    // matching review-tool provider; this package unwraps RSA-OAEP-SHA256 only.
    throw new DecryptError(
      "unsupported quarantine key wrap provider: unwrap requires the matching review-tool provider",
    );
  }

  let pqShare: Uint8Array<ArrayBuffer> | null = null;
  if (envelope.version === PQ_ENVELOPE_VERSION) {
    if (pqKey === undefined) {
      throw new DecryptError("this quarantine item needs the ML-KEM key of a security key");
    }
    pqShare = await pqShareOf(envelope, pqKey);
  }
  const aesKey = enc.key_wrap === PQ_ONLY_KEY_WRAP ? null : await unwrapRsaKey(enc, privateKey, keyId);
  let key: CryptoKey;
  if (pqShare !== null) {
    key = await deriveItemKey(enc.key_wrap, aesKey === null ? null : new Uint8Array(aesKey), pqShare);
  } else {
    key = await crypto.subtle.importKey("raw", aesKey as ArrayBuffer, { name: "AES-GCM" }, false, ["decrypt"]);
  }

  const plaintext = await decryptPayload(envelope, key);
  if ((await sha256Hex(plaintext)) !== envelope.sha256) {
    throw new DecryptError("quarantine object digest mismatch");
  }
  const parsed = parseDecryptedJson(plaintext);
  checkEnvelopeMetadata(parsed, envelope);
  return parsed;
}

// A local review agent performs the token/provider unwrap and all Python envelope
// checks. Recheck its returned object before it can be submitted for approval.
export async function verifyReviewedObject(
  envelope: EncryptedQuarantineEnvelope,
  value: unknown,
): Promise<DecryptedQuarantineObject> {
  validateEnvelope(envelope);
  const parsed = parseDecrypted(value);
  if ((await sha256Hex(canonicalDecrypted(parsed))) !== envelope.sha256) {
    throw new DecryptError("quarantine object digest mismatch");
  }
  checkEnvelopeMetadata(parsed, envelope);
  return parsed;
}

export { canonicalDecrypted };
