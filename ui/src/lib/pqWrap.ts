// Post-quantum key wrap of version 3 quarantine envelopes; mirrors memory_router/pq_wrap.py.
// An ML-KEM-768 key opens a 32-byte share. The item key comes from that share and,
// in the hybrid wrap, from a second share that an RSA recipient opens.

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import type { PqWrappedKey } from "./types";

export const PQ_KEM = "ML-KEM-768";
export const HYBRID_KEY_WRAP = "RSA-OAEP-SHA256+ML-KEM-768";
export const PQ_ONLY_KEY_WRAP = PQ_KEM;
export const PQ_ENVELOPE_VERSION = 3;
export const SHARE_BYTES = 32;
export const PQ_SEED_BYTES = 64;
export const PQ_CIPHERTEXT_BYTES = 1088;
export const PQ_WRAPPED_SHARE_BYTES = SHARE_BYTES + 8;

const encoder = new TextEncoder();
const SHARE_INFO = encoder.encode("memory-router quarantine pq share v1");
const DEK_INFO = "memory-router quarantine dek v3 ";

type Bytes = Uint8Array<ArrayBuffer>;

function concat(...parts: readonly Uint8Array[]): Bytes {
  const result = new Uint8Array(new ArrayBuffer(parts.reduce((size, part) => size + part.byteLength, 0)));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}

function hexToBytes(hex: string): Bytes {
  const result = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let index = 0; index < result.length; index += 1) {
    result[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return result;
}

function fromBase64(value: string): Bytes {
  const binary = atob(value);
  const result = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) result[index] = binary.codePointAt(index) ?? 0;
  return result;
}

export interface PqKeyPair {
  readonly publicKey: Bytes;
  // The decapsulation key. It stays in this tab.
  readonly secretKey: Bytes;
}

// FIPS 203 key generation from the 64-byte seed that the security key seals.
export function pqKeyPair(seed: Uint8Array): PqKeyPair {
  if (seed.byteLength !== PQ_SEED_BYTES) throw new Error("invalid ML-KEM seed length");
  const pair = ml_kem768.keygen(seed);
  return { publicKey: pair.publicKey, secretKey: pair.secretKey };
}

// The recipient key id: lowercase hex SHA-256 of the raw encapsulation key.
export async function pqKeyId(publicKey: Bytes): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Opens the share of one ML-KEM recipient entry. Throws when the key is not its recipient.
export async function openPqShare(secretKey: Uint8Array, entry: PqWrappedKey): Promise<Bytes> {
  const kemCt = fromBase64(entry.kem_ct_b64);
  const sharedSecret = ml_kem768.decapsulate(kemCt, secretKey);
  try {
    const info = concat(SHARE_INFO, hexToBytes(entry.key_id), new Uint8Array(await crypto.subtle.digest("SHA-256", kemCt)));
    const material = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
    const wrapping = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info },
      material,
      { name: "AES-KW", length: 256 },
      false,
      ["unwrapKey"],
    );
    // AES key wrap (RFC 3394) checks the share. WebCrypto gives it as a key, thus export it.
    const share = await crypto.subtle.unwrapKey("raw", fromBase64(entry.wrapped_key_b64), wrapping, "AES-KW", "AES-GCM", true, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.exportKey("raw", share));
  } finally {
    sharedSecret.fill(0);
  }
}

// The AES-256-GCM item key of a version 3 envelope. rsaShare is null for the ML-KEM-only wrap.
export async function deriveItemKey(keyWrap: string, rsaShare: Uint8Array | null, pqShare: Uint8Array): Promise<CryptoKey> {
  const hybrid = keyWrap === HYBRID_KEY_WRAP;
  if ((!hybrid && keyWrap !== PQ_ONLY_KEY_WRAP) || hybrid !== (rsaShare !== null)) {
    throw new Error("unsupported quarantine key wrapping algorithm");
  }
  const shares = rsaShare === null ? [pqShare] : [rsaShare, pqShare];
  if (shares.some((share) => share.byteLength !== SHARE_BYTES)) throw new Error("invalid quarantine key share length");
  const joined = concat(...shares);
  try {
    const material = await crypto.subtle.importKey("raw", joined, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode(DEK_INFO + keyWrap) },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
  } finally {
    joined.fill(0);
  }
}
