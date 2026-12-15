import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64urlToBytes, bytesToBase64url, HardwareKeyError, type HardwareSession } from "../../src/lib/hardwareKey";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { pqKeyId } from "../../src/lib/pqWrap";
import { enableDecryption, listDecryptKeys, unlockDecryptKey, type DecryptKey } from "../../src/lib/prfDecrypt";

const TOKEN = `mrhk_${"a".repeat(32)}.${"b".repeat(43)}`;
const REF = "c".repeat(64);
const SESSION: HardwareSession = { kind: "hardware", token: TOKEN, expiresAt: "2099-01-01T00:00:00Z", credential: REF, postponeStepUp: false };
const PRF_ID = new Uint8Array([7, 7, 7]);
const LOGIN_ID = new Uint8Array([9, 9]);

class FakePublicKeyCredential {
  readonly type = "public-key";
  readonly response = {
    clientDataJSON: new ArrayBuffer(1),
    authenticatorData: new ArrayBuffer(1),
    signature: new ArrayBuffer(1),
    userHandle: null,
  };
  constructor(
    readonly rawId: ArrayBuffer,
    private readonly extensions: AuthenticationExtensionsClientOutputs,
  ) {}
  get id(): string {
    return bytesToBase64url(this.rawId);
  }
  getClientExtensionResults(): AuthenticationExtensionsClientOutputs {
    return this.extensions;
  }
}

function prf(seed: number): ArrayBuffer {
  return new Uint8Array(32).fill(seed).buffer;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

let get: ReturnType<typeof vi.fn>;
let create: ReturnType<typeof vi.fn>;
let fetchMock: ReturnType<typeof vi.fn>;

function posted(index: number): Record<string, unknown> {
  const init = fetchMock.mock.calls[index]?.[1] as { body: string };
  return JSON.parse(init.body) as Record<string, unknown>;
}

// Runs the enable flow against a fake security key; returns what the router stores.
async function enable(seed: number, atCreation: boolean, algorithm: DecryptKey["algorithm"] = "RSA-OAEP-SHA256"): Promise<DecryptKey> {
  create.mockResolvedValueOnce(
    new FakePublicKeyCredential(PRF_ID.buffer, { prf: { enabled: true, ...(atCreation ? { results: { first: prf(seed) } } : {}) } }),
  );
  if (!atCreation) get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(seed) } } }));
  get.mockResolvedValueOnce(new FakePublicKeyCredential(LOGIN_ID.buffer, {}));
  fetchMock.mockResolvedValueOnce(
    json({ challenge_id: "challenge-1", public_key: { challenge: "AQID", rpId: "localhost", allowCredentials: [{ id: bytesToBase64url(LOGIN_ID), type: "public-key" }] } }),
  );
  fetchMock.mockResolvedValueOnce(
    json({ enabled: true, credential: REF, credential_id: bytesToBase64url(PRF_ID), key_id: "pending", encrypted_private_key: "", created_at: "2026-12-04T00:00:00Z", algorithm }, 201),
  );
  const stored = await enableDecryption(SESSION, "localhost", REF, algorithm);
  const stepUp = posted(fetchMock.mock.calls.length - 2) as { key_id: string };
  const sent = posted(fetchMock.mock.calls.length - 1) as { encrypted_private_key: string };
  return { ...stored, key_id: stepUp.key_id, encrypted_private_key: sent.encrypted_private_key };
}

beforeEach(() => {
  get = vi.fn();
  create = vi.fn();
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("PublicKeyCredential", FakePublicKeyCredential);
  vi.stubGlobal("navigator", { credentials: { get, create } });
});

afterEach(() => vi.unstubAllGlobals());

describe("security-key decrypt keys", () => {
  it.each([true, false])("enables a key and opens it again (PRF output at creation: %s)", async (atCreation) => {
    const stored = await enable(1, atCreation);
    const creation = (create.mock.calls[0]?.[0] as CredentialCreationOptions).publicKey;
    expect(creation?.rp.id).toBe("localhost");
    expect(creation?.authenticatorSelection).toEqual({ authenticatorAttachment: "cross-platform", residentKey: "discouraged", userVerification: "required" });
    expect(creation?.extensions?.prf?.eval?.first).toBeInstanceOf(Uint8Array);
    expect(get).toHaveBeenCalledTimes(atCreation ? 1 : 2);

    const stepUp = posted(0);
    expect(stepUp).toEqual({ action: "enable_decrypt", credential: REF, key_id: stored.key_id });
    const body = posted(1);
    expect(Object.keys(body).sort()).toEqual(["algorithm", "credential", "credential_id", "encrypted_private_key", "public_key", "step_up"]);
    expect(body.algorithm).toBe("RSA-OAEP-SHA256");
    expect(body.credential_id).toBe(bytesToBase64url(PRF_ID));
    // The router gets the assertion without extension results: no PRF output leaves the tab.
    expect((body.step_up as { credential: { clientExtensionResults: unknown } }).credential.clientExtensionResults).toEqual({});
    const spki = Uint8Array.from(atob(String(body.public_key)), (char) => char.codePointAt(0) ?? 0);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki));
    expect(Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")).toBe(stored.key_id);

    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(1) } } }));
    const unlocked = await unlockDecryptKey("localhost", [stored]);
    expect(unlocked.keyId).toBe(stored.key_id);
    const rsaKey = unlocked.key as CryptoKey;
    expect(rsaKey.extractable).toBe(false);
    expect(unlocked.pqSecret).toBeUndefined();
    const request = (get.mock.calls.at(-1)?.[0] as CredentialRequestOptions).publicKey;
    expect(request?.userVerification).toBe("required");
    expect(request?.allowCredentials?.map((entry) => bytesToBase64url(entry.id as Uint8Array))).toEqual([stored.credential_id]);

    // The opened key is the private key of the public key that the router has.
    const publicKey = await crypto.subtle.importKey("spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
    const wrapped = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, new Uint8Array([1, 2, 3]));
    expect([...new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, rsaKey, wrapped))]).toEqual([1, 2, 3]);
  });

  it("enables an ML-KEM key and opens it again", async () => {
    const stored = await enable(1, true, "ML-KEM-768");
    const body = posted(1);
    expect(body.algorithm).toBe("ML-KEM-768");
    const publicKey = Uint8Array.from(atob(String(body.public_key)), (char) => char.codePointAt(0) ?? 0);
    expect(publicKey).toHaveLength(1184);
    expect(await pqKeyId(publicKey)).toBe(stored.key_id);
    // The seed with the AES-GCM IV and tag: the router gets no decapsulation key.
    expect(base64urlToBytes(stored.encrypted_private_key)).toHaveLength(12 + 64 + 16);

    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(1) } } }));
    const unlocked = await unlockDecryptKey("localhost", [stored]);
    expect(unlocked).toMatchObject({ key: null, keyId: stored.key_id });
    const sealed = ml_kem768.encapsulate(publicKey);
    expect([...ml_kem768.decapsulate(sealed.cipherText, unlocked.pqSecret as Uint8Array)]).toEqual([...sealed.sharedSecret]);

    // The RSA wrapping key does not open an ML-KEM seed, and a changed key id is refused.
    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(1) } } }));
    await expect(unlockDecryptKey("localhost", [{ ...stored, algorithm: "RSA-OAEP-SHA256" }])).rejects.toThrow("cannot open its decrypt key");
    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(2) } } }));
    await expect(unlockDecryptKey("localhost", [stored])).rejects.toThrow("cannot open its decrypt key");
  });

  it("refuses another PRF output, a changed key id, and an unknown credential", async () => {
    const stored = await enable(1, true);
    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(2) } } }));
    await expect(unlockDecryptKey("localhost", [stored])).rejects.toThrow("cannot open its decrypt key");
    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { results: { first: prf(1) } } }));
    await expect(unlockDecryptKey("localhost", [{ ...stored, key_id: "f".repeat(64) }])).rejects.toThrow("cannot open its decrypt key");
    get.mockResolvedValueOnce(new FakePublicKeyCredential(LOGIN_ID.buffer, { prf: { results: { first: prf(1) } } }));
    await expect(unlockDecryptKey("localhost", [stored])).rejects.toThrow("unknown credential");
  });

  it("reports a browser or key without PRF, and a cancelled prompt", async () => {
    create.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, { prf: { enabled: false } }));
    await expect(enableDecryption(SESSION, "localhost", REF, "RSA-OAEP-SHA256")).rejects.toMatchObject({ code: "hardware_key_unsupported" });
    expect(fetchMock).not.toHaveBeenCalled();

    const key: DecryptKey = { credential: REF, credential_id: bytesToBase64url(PRF_ID), key_id: "a".repeat(64), encrypted_private_key: "AAAA", created_at: "", algorithm: "RSA-OAEP-SHA256" as const };
    get.mockResolvedValueOnce(new FakePublicKeyCredential(PRF_ID.buffer, {}));
    await expect(unlockDecryptKey("localhost", [key])).rejects.toMatchObject({ code: "hardware_key_unsupported" });
    get.mockRejectedValueOnce(new DOMException("no", "NotAllowedError"));
    await expect(unlockDecryptKey("localhost", [key])).rejects.toMatchObject({ code: "hardware_key_cancelled" });
    get.mockRejectedValueOnce(new Error("device"));
    await expect(unlockDecryptKey("localhost", [key])).rejects.toMatchObject({ code: "hardware_key_failed" });
    get.mockResolvedValueOnce(null);
    await expect(unlockDecryptKey("localhost", [key])).rejects.toBeInstanceOf(HardwareKeyError);
  });

  it("lists the decrypt keys and rejects an invalid list", async () => {
    const key = { credential: REF, credential_id: "BwcH", key_id: "a".repeat(64), encrypted_private_key: "AAAA", created_at: "2026-12-04T00:00:00Z", algorithm: "RSA-OAEP-SHA256" as const };
    fetchMock.mockResolvedValueOnce(json({ available: true, rp_id: "localhost", algorithm: "RSA-OAEP-SHA256", keys: [key] }));
    expect(await listDecryptKeys(SESSION)).toEqual({ available: true, rpId: "localhost", algorithm: "RSA-OAEP-SHA256" as const, keys: [key] });
    expect((fetchMock.mock.calls[0]?.[1] as { headers: Record<string, string> }).headers).toMatchObject({ Authorization: `Bearer ${TOKEN}` });
    for (const body of [{ available: true, rp_id: "localhost", algorithm: "RSA-OAEP-SHA256", keys: [{ ...key, key_id: "short" }] }, { available: "yes", rp_id: "localhost", algorithm: "RSA-OAEP-SHA256", keys: [] }, { available: true, rp_id: "localhost", algorithm: "RSA-OAEP-SHA256", keys: [null] }, { available: true, rp_id: "localhost", algorithm: "RSA", keys: [] }, { available: true, rp_id: "localhost", algorithm: "RSA-OAEP-SHA256", keys: [{ ...key, algorithm: "none" }] }]) {
      fetchMock.mockResolvedValueOnce(json(body));
      await expect(listDecryptKeys(SESSION)).rejects.toThrow("invalid decrypt key list");
    }
    expect([...base64urlToBytes(key.credential_id)]).toEqual([...PRF_ID]);
  });
});
