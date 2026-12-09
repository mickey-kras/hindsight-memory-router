// Security-key decryption (WebAuthn PRF). Each enrolled security key can hold a
// second credential whose PRF output encrypts a private key: an RSA key, or the
// seed of an ML-KEM-768 key when the router uses the post-quantum key wrap. The
// router stores the public key and the encrypted private key. The PRF output and
// the private key stay in this browser tab.

import {
  base64urlToBytes,
  bytesToBase64url,
  confirmWithKey,
  HardwareKeyError,
  type HardwareSession,
} from "./hardwareKey";
import { sendJson } from "./http";
import { PQ_KEM, PQ_SEED_BYTES, pqKeyId, pqKeyPair } from "./pqWrap";

const DECRYPT_KEYS = "/auth/console/decrypt-keys";
const encoder = new TextEncoder();
// One PRF input for all keys: the PRF key is different for each credential.
const PRF_INPUT = encoder.encode("memory-router quarantine decrypt v1");
const RSA_OAEP = { name: "RSA-OAEP", hash: "SHA-256" } as const;
const RSA_KEY = "RSA-OAEP-SHA256";
export type DecryptKeyAlgorithm = typeof RSA_KEY | typeof PQ_KEM;
const HKDF_INFO: Readonly<Record<DecryptKeyAlgorithm, Uint8Array<ArrayBuffer>>> = {
  [RSA_KEY]: encoder.encode("memory-router quarantine decrypt private key v1"),
  [PQ_KEM]: encoder.encode("memory-router quarantine decrypt ml-kem seed v1"),
};
const IV_BYTES = 12;
const KEY_ID_RE = /^[0-9a-f]{64}$/;
const NO_PRF = "this browser or security key gives no PRF output; use the review agent";

export interface DecryptKey {
  // Reference of the enrolled security key that owns this decrypt key.
  readonly credential: string;
  // The PRF credential on that security key.
  readonly credential_id: string;
  readonly key_id: string;
  readonly encrypted_private_key: string;
  readonly created_at: string;
  readonly algorithm: DecryptKeyAlgorithm;
}

export interface DecryptKeys {
  readonly available: boolean;
  readonly rpId: string;
  // The algorithm of the decrypt keys that the router accepts now.
  readonly algorithm: DecryptKeyAlgorithm;
  readonly keys: readonly DecryptKey[];
}

export interface UnlockedKey {
  // The RSA key; null when the security key holds an ML-KEM key.
  readonly key: CryptoKey | null;
  readonly keyId: string;
  // The ML-KEM-768 decapsulation key. WebCrypto has no ML-KEM, thus it is bytes in this tab.
  readonly pqSecret?: Uint8Array;
}

function isAlgorithm(value: unknown): value is DecryptKeyAlgorithm {
  return value === RSA_KEY || value === PQ_KEM;
}

function isDecryptKey(value: unknown): value is DecryptKey {
  if (typeof value !== "object" || value === null) return false;
  const key = value as Record<string, unknown>;
  return (
    typeof key.credential === "string" &&
    typeof key.credential_id === "string" &&
    typeof key.key_id === "string" &&
    KEY_ID_RE.test(key.key_id) &&
    typeof key.encrypted_private_key === "string" &&
    typeof key.created_at === "string" &&
    isAlgorithm(key.algorithm)
  );
}

export async function listDecryptKeys(session: HardwareSession): Promise<DecryptKeys> {
  const body = await sendJson<Record<string, unknown>>(DECRYPT_KEYS, `Bearer ${session.token}`, { cache: "no-store" });
  if (typeof body.available !== "boolean" || typeof body.rp_id !== "string" || !isAlgorithm(body.algorithm) || !Array.isArray(body.keys) || !body.keys.every(isDecryptKey)) {
    throw new HardwareKeyError("hardware_key_failed", "invalid decrypt key list");
  }
  return { available: body.available, rpId: body.rp_id, algorithm: body.algorithm, keys: body.keys };
}

function random(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(new ArrayBuffer(length)));
}

async function ceremony(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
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
  return credential;
}

function prfOutput(credential: PublicKeyCredential): Uint8Array<ArrayBuffer> | null {
  const first = credential.getClientExtensionResults().prf?.results?.first;
  if (first === undefined) return null;
  const view = first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength));
  copy.set(view);
  return copy;
}

// One touch and PIN; returns the credential that answered and its PRF output.
async function evaluatePrf(rpId: string, credentialIds: readonly string[]): Promise<{ id: string; prf: Uint8Array<ArrayBuffer> }> {
  const credential = await ceremony(() =>
    navigator.credentials.get({
      publicKey: {
        challenge: random(32),
        rpId,
        allowCredentials: credentialIds.map((id) => ({ type: "public-key", id: base64urlToBytes(id) })),
        userVerification: "required",
        extensions: { prf: { eval: { first: PRF_INPUT } } },
      },
    }),
  );
  const prf = prfOutput(credential);
  if (prf === null) throw new HardwareKeyError("hardware_key_unsupported", NO_PRF);
  return { id: bytesToBase64url(credential.rawId), prf };
}

// The PRF output is key material for HKDF. The array is cleared after the import.
async function wrappingKey(prf: Uint8Array<ArrayBuffer>, usage: "encrypt" | "decrypt", algorithm: DecryptKeyAlgorithm): Promise<CryptoKey> {
  try {
    const material = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: HKDF_INFO[algorithm] },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      [usage],
    );
  } finally {
    prf.fill(0);
  }
}

async function keyIdOf(spki: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function base64(value: ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(value)) binary += String.fromCodePoint(byte);
  return btoa(binary);
}

// Makes a PRF credential on the security key. Returns its id and, if the key
// gives it at creation, the PRF output.
async function createPrfCredential(rpId: string): Promise<{ id: string; prf: Uint8Array<ArrayBuffer> | null }> {
  const created = await ceremony(() =>
    navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: "Memory Router" },
        user: { id: random(16), name: "quarantine-decrypt", displayName: "Quarantine decryption" },
        challenge: random(32),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "cross-platform",
          residentKey: "discouraged",
          userVerification: "required",
        },
        attestation: "none",
        extensions: { prf: { eval: { first: PRF_INPUT } } },
      },
    }),
  );
  if (created.getClientExtensionResults().prf?.enabled !== true) {
    throw new HardwareKeyError("hardware_key_unsupported", NO_PRF);
  }
  return { id: bytesToBase64url(created.rawId), prf: prfOutput(created) };
}

interface NewKey {
  readonly keyId: string;
  // What the router stores: DER SPKI for RSA, the raw encapsulation key for ML-KEM.
  readonly publicKey: ArrayBuffer;
  // What the PRF output encrypts: PKCS #8 for RSA, the 64-byte seed for ML-KEM.
  readonly secret: Uint8Array<ArrayBuffer>;
}

async function newRsaKey(): Promise<NewKey> {
  const pair = await crypto.subtle.generateKey(
    { ...RSA_OAEP, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["decrypt"],
  );
  const publicKey = await crypto.subtle.exportKey("spki", pair.publicKey);
  return {
    keyId: await keyIdOf(publicKey),
    publicKey,
    secret: new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
  };
}

async function newPqKey(): Promise<NewKey> {
  const secret = random(PQ_SEED_BYTES);
  const pair = pqKeyPair(secret);
  pair.secretKey.fill(0);
  return { keyId: await pqKeyId(pair.publicKey), publicKey: pair.publicKey.buffer, secret };
}

// Lets the security key with this reference decrypt the items that the router
// quarantines from now on. The same security key must answer each prompt.
export async function enableDecryption(
  session: HardwareSession,
  rpId: string,
  credential: string,
  algorithm: DecryptKeyAlgorithm,
): Promise<DecryptKey> {
  const created = await createPrfCredential(rpId);
  const prf = created.prf ?? (await evaluatePrf(rpId, [created.id])).prf;
  const wrapping = await wrappingKey(prf, "encrypt", algorithm);
  const { keyId, publicKey, secret } = await (algorithm === PQ_KEM ? newPqKey() : newRsaKey());
  const iv = random(IV_BYTES);
  let sealed: Uint8Array;
  try {
    sealed = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(keyId) }, wrapping, secret),
    );
  } finally {
    secret.fill(0);
  }
  const blob = new Uint8Array(iv.byteLength + sealed.byteLength);
  blob.set(iv);
  blob.set(sealed, iv.byteLength);
  const step_up = await confirmWithKey(session, { action: "enable_decrypt", credential, key_id: keyId });
  return sendJson<DecryptKey>(DECRYPT_KEYS, `Bearer ${session.token}`, {
    method: "POST",
    cache: "no-store",
    body: JSON.stringify({
      credential,
      credential_id: created.id,
      algorithm,
      public_key: base64(publicKey),
      encrypted_private_key: bytesToBase64url(blob),
      step_up,
    }),
  });
}

// One touch and PIN opens the private key of the security key that answers.
// The key stays in this tab. An RSA key is not extractable.
export async function unlockDecryptKey(rpId: string, keys: readonly DecryptKey[]): Promise<UnlockedKey> {
  const answer = await evaluatePrf(
    rpId,
    keys.map((key) => key.credential_id),
  );
  const match = keys.find((key) => key.credential_id === answer.id);
  if (match === undefined) {
    answer.prf.fill(0);
    throw new HardwareKeyError("hardware_key_failed", "the security key answered with an unknown credential");
  }
  const wrapping = await wrappingKey(answer.prf, "decrypt", match.algorithm);
  const blob = base64urlToBytes(match.encrypted_private_key);
  let secret: Uint8Array<ArrayBuffer>;
  try {
    secret = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: blob.slice(0, IV_BYTES), additionalData: encoder.encode(match.key_id) },
        wrapping,
        blob.slice(IV_BYTES),
      ),
    );
  } catch {
    throw new HardwareKeyError("hardware_key_failed", "the security key cannot open its decrypt key");
  }
  try {
    if (match.algorithm === PQ_KEM) {
      const pair = pqKeyPair(secret);
      if ((await pqKeyId(pair.publicKey)) !== match.key_id) {
        pair.secretKey.fill(0);
        throw new HardwareKeyError("hardware_key_failed", "the security key cannot open its decrypt key");
      }
      return { key: null, keyId: match.key_id, pqSecret: pair.secretKey };
    }
    const key = await crypto.subtle.importKey("pkcs8", secret, RSA_OAEP, false, ["decrypt"]);
    return { key, keyId: match.key_id };
  } finally {
    secret.fill(0);
  }
}
