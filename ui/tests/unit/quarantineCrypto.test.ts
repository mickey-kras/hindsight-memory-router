// Conformance tests against golden fixtures produced by the router's own
// memory_router/envelope.py (see tests/fixtures). If the TS port diverges from
// the Python implementation, these tests fail.

import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import {
  canonicalDecrypted,
  decryptEnvelope,
  importDecryptionKeyPem,
  DecryptError,
  HARDWARE_KEY_MODE_IMPORT_REFUSED,
  verifyReviewedObject,
  recipientKeyIdFromPem,
  validateEnvelope,
  pqShareOf,
} from "../../src/lib/quarantineCrypto";
import { deriveItemKey, pqKeyId, pqKeyPair } from "../../src/lib/pqWrap";
import { sha256Hex } from "../../src/lib/jcs";
import type {
  DecryptedQuarantineObject,
  EncryptedQuarantineEnvelope,
  ReviewReason,
} from "../../src/lib/types";
import { REASONS } from "../../src/lib/types";

const FIXTURES = new URL("../fixtures/", import.meta.url);

function fixture<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(name, FIXTURES), "utf8")) as T;
}

const privatePem = readFileSync(new URL("quarantine-private.pem", FIXTURES), "utf8");

const IDS = [
  "q_retain_0123456789abcdef",
  "q_recall_aaaabbbbccccdddd",
  "q_query_f00df00df00df00d",
  "q_findings_0123456789abcdef",
];

describe("decryptEnvelope conformance", () => {
  it.each(REASONS)("decrypts the supported reason %s", async (reason) => {
    const envelopes = fixture<Record<ReviewReason, EncryptedQuarantineEnvelope>>("reasons.json");
    const key = await importDecryptionKeyPem(privatePem);
    const decrypted = await decryptEnvelope(envelopes[reason], key);
    expect(decrypted.reason).toBe(reason);
  });

  it.each(IDS)("%s: decrypts to the Python-verified object", async (id) => {
    const envelope = fixture<EncryptedQuarantineEnvelope>(`${id}.envelope.json`);
    const expected = fixture<DecryptedQuarantineObject>(`${id}.decrypted.json`);
    const key = await importDecryptionKeyPem(privatePem);
    const decrypted = await decryptEnvelope(envelope, key);
    expect(decrypted).toEqual(expected);
  });

  it.each(IDS)("%s: canonical form matches the Python hash input byte-for-byte", (id) => {
    const expectedCanonical = readFileSync(new URL(`${id}.canonical.txt`, FIXTURES), "utf8");
    const decrypted = fixture<DecryptedQuarantineObject>(`${id}.decrypted.json`);
    expect(canonicalDecrypted(decrypted)).toBe(expectedCanonical);
  });

  it("refuses a pasted key in hardware-key mode and imports it with the mode off", async () => {
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    await expect(importDecryptionKeyPem(privatePem, true)).rejects.toThrow(DecryptError);
    await expect(importDecryptionKeyPem(privatePem, true)).rejects.toThrow(HARDWARE_KEY_MODE_IMPORT_REFUSED);
    expect(importKey).not.toHaveBeenCalled();
    expect((await importDecryptionKeyPem(privatePem, false)).extractable).toBe(false);
    expect((await importDecryptionKeyPem(privatePem)).type).toBe("private");
    expect(importKey).toHaveBeenCalledTimes(2);
    importKey.mockRestore();
  });

  it("rejects the wrong decryption key", async () => {
    const envelope = fixture<EncryptedQuarantineEnvelope>(
      "q_retain_0123456789abcdef.envelope.json",
    );
    const other = await crypto.subtle.generateKey({ name: "RSA-OAEP", hash: "SHA-256", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]) }, false, ["decrypt"]);
    await expect(decryptEnvelope(envelope, other.privateKey)).rejects.toThrow(DecryptError);
  });

  it("rejects a tampered ciphertext", async () => {
    const envelope = fixture<EncryptedQuarantineEnvelope>(
      "q_retain_0123456789abcdef.envelope.json",
    );
    const tampered = {
      ...envelope,
      ciphertext_b64: envelope.ciphertext_b64.replace(/.$/, envelope.ciphertext_b64.endsWith("A") ? "B" : "A"),
    };
    const key = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(tampered, key)).rejects.toThrow(DecryptError);
  });

  it("rejects envelope metadata that disagrees with the payload", async () => {
    const envelope = fixture<EncryptedQuarantineEnvelope>(
      "q_retain_0123456789abcdef.envelope.json",
    );
    const tampered = { ...envelope, reason: "auth_failed" as const };
    const key = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(tampered, key)).rejects.toThrow(DecryptError);
  });
});

describe("key wrap provider fail-closed", () => {
  function withProvider(
    encryption: Record<string, unknown>,
  ): EncryptedQuarantineEnvelope {
    const envelope = fixture<EncryptedQuarantineEnvelope>(
      "q_retain_0123456789abcdef.envelope.json",
    );
    return { ...envelope, encryption: { ...envelope.encryption, ...encryption } };
  }

  it("rejects an RSA envelope carrying an inert provider block", async () => {
    // Golden fixture from create_provider_envelope: valid RSA-OAEP wrap, but
    // the provider block means unwrap requires the matching review-tool
    // provider. Python decrypt_envelope rejects it; the UI must too.
    const envelope = fixture<EncryptedQuarantineEnvelope>(
      "q_provider_0123456789abcdef.envelope.json",
    );
    expect(envelope.encryption.key_wrap).toBe("RSA-OAEP-SHA256");
    expect(envelope.encryption.provider).toEqual({ name: "fixture-inert", version: 1 });
    const key = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(envelope, key)).rejects.toThrow(
      "unsupported quarantine key wrap provider",
    );
  });

  it("rejects a provider envelope before touching the key", async () => {
    const envelope = withProvider({ provider: { name: "sidecar", version: 2 } });
    const wrongKey = crypto.subtle.generateKey(
      { name: "RSA-OAEP", hash: "SHA-256", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]) },
      false,
      ["decrypt"],
    );
    await expect(decryptEnvelope(envelope, (await wrongKey).privateKey)).rejects.toThrow(
      "unsupported quarantine key wrap provider",
    );
  });

  it.each([
    ["a non-object provider", { provider: "sidecar" }],
    ["a provider missing version", { provider: { name: "sidecar" } }],
    ["a provider with extra fields", { provider: { name: "sidecar", version: 1, url: "https://x" } }],
    ["a provider with a bad name", { provider: { name: "bad name!", version: 1 } }],
    ["a provider with a zero version", { provider: { name: "sidecar", version: 0 } }],
    ["a provider with a float version", { provider: { name: "sidecar", version: 1.5 } }],
    ["a provider with a string version", { provider: { name: "sidecar", version: "1" } }],
    ["a provider with a boolean version", { provider: { name: "sidecar", version: true } }],
  ])("fails closed on %s", async (_label, encryption) => {
    const key = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(withProvider(encryption), key)).rejects.toThrow(
      "invalid quarantine key wrap provider",
    );
  });

  it("rejects an unknown key_wrap without a provider block", async () => {
    const key = await importDecryptionKeyPem(privatePem);
    await expect(
      decryptEnvelope(withProvider({ key_wrap: "WRAP-SIDECAR" }), key),
    ).rejects.toThrow("unsupported quarantine key wrapping algorithm");
  });

  it("rejects a malformed key_wrap token alongside a provider block", async () => {
    const key = await importDecryptionKeyPem(privatePem);
    await expect(
      decryptEnvelope(
        withProvider({ key_wrap: "not a token", provider: { name: "sidecar", version: 1 } }),
        key,
      ),
    ).rejects.toThrow("unsupported quarantine key wrapping algorithm");
  });

  it("rejects a numeric key_wrap without regex coercion, like Python", async () => {
    const key = await importDecryptionKeyPem(privatePem);
    await expect(
      decryptEnvelope(
        withProvider({ key_wrap: 123, provider: { name: "sidecar", version: 1 } }),
        key,
      ),
    ).rejects.toThrow("unsupported quarantine key wrapping algorithm");
  });
});

describe("importDecryptionKeyPem", () => {
  it("imports as non-extractable", async () => {
    const key = await importDecryptionKeyPem(privatePem);
    expect(key.extractable).toBe(false);
    expect(key.type).toBe("private");
  });

  it("rejects garbage input", async () => {
    await expect(importDecryptionKeyPem("not a key")).rejects.toThrow(DecryptError);
  });

  it("rejects encrypted PEM", async () => {
    await expect(
      importDecryptionKeyPem("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"),
    ).rejects.toThrow(DecryptError);
  });
});

describe("scan findings", () => {
  const findings = [
    { rule: "prompt_injection", category: "suspicious_content", path: "/body/items/0/content", excerpts: ["ignore previous"] },
    { rule: "secret", category: "credential", excerpts: ["sk-1"] },
  ];

  async function reviewed(scanFindings: unknown) {
    const envelope = fixture<EncryptedQuarantineEnvelope>("q_retain_0123456789abcdef.envelope.json");
    const object = { ...fixture<DecryptedQuarantineObject>("q_retain_0123456789abcdef.decrypted.json"), scan_findings: scanFindings };
    const canonical = canonicalDecrypted(object as DecryptedQuarantineObject);
    return verifyReviewedObject({ ...envelope, sha256: await sha256Hex(canonical) }, object);
  }

  it("keeps findings in the parsed object and the digest input", async () => {
    const parsed = await reviewed(findings);
    expect(parsed.scan_findings).toEqual(findings);
    expect(canonicalDecrypted(parsed)).toContain('"scan_findings":[{"category":"suspicious_content"');
  });

  it("rejects a digest computed without the findings", async () => {
    const envelope = fixture<EncryptedQuarantineEnvelope>("q_retain_0123456789abcdef.envelope.json");
    const object = { ...fixture<DecryptedQuarantineObject>("q_retain_0123456789abcdef.decrypted.json"), scan_findings: findings };
    await expect(verifyReviewedObject(envelope, object)).rejects.toThrow("quarantine object digest mismatch");
  });

  it.each([
    [[], "scan_findings must be a non-empty array"],
    [null, "scan_findings must be a non-empty array"],
    [["text"], "scan finding must be an object"],
    [[{ rule: "r", category: "c", excerpts: [], extra: 1 }], "invalid scan finding"],
    [[{ rule: 1, category: "c", excerpts: [] }], "invalid scan finding"],
    [[{ rule: "r", category: "c", path: 1, excerpts: [] }], "invalid scan finding"],
    [[{ rule: "r", category: "c", excerpts: [1] }], "invalid scan finding"],
    [[{ rule: "r", category: "c" }], "invalid scan finding"],
  ])("rejects malformed findings %j", async (value, message) => {
    await expect(reviewed(value)).rejects.toThrow(message);
  });
});

describe("version 3 envelopes (ML-KEM-768)", () => {
  const hybrid = fixture<EncryptedQuarantineEnvelope>("q_hybrid_0123456789abcdef.envelope.json");
  const pqOnly = fixture<EncryptedQuarantineEnvelope>("q_pqonly_0123456789abcdef.envelope.json");
  const stored = fixture<{ seed_b64: string; key_id: string }>("pq-key.json");
  const pair = pqKeyPair(Uint8Array.from(atob(stored.seed_b64), (char) => char.codePointAt(0) ?? 0));
  const pqKey = { secretKey: pair.secretKey, keyId: stored.key_id };
  const copy = (envelope: EncryptedQuarantineEnvelope): EncryptedQuarantineEnvelope =>
    JSON.parse(JSON.stringify(envelope)) as EncryptedQuarantineEnvelope;
  const change = (envelope: EncryptedQuarantineEnvelope, encryption: Record<string, unknown>): EncryptedQuarantineEnvelope =>
    ({ ...copy(envelope), encryption: { ...copy(envelope).encryption, ...encryption } });

  it("derives the same key and key id as the router", async () => {
    expect(await pqKeyId(pair.publicKey)).toBe(stored.key_id);
    expect(() => pqKeyPair(new Uint8Array(32))).toThrow("invalid ML-KEM seed length");
  });

  it("decrypts the ML-KEM-only key wrap without an RSA key", async () => {
    expect(pqOnly.version).toBe(3);
    expect(pqOnly.encryption.wrapped_keys).toBeUndefined();
    const decrypted = await decryptEnvelope(pqOnly, null, undefined, pqKey);
    expect(decrypted.quarantine_id).toBe("q_pqonly_0123456789abcdef");
    expect(await sha256Hex(canonicalDecrypted(decrypted))).toBe(pqOnly.sha256);
  });

  it("decrypts the hybrid key wrap with the two shares only", async () => {
    const rsaKey = await importDecryptionKeyPem(privatePem);
    const rsaKeyId = await recipientKeyIdFromPem(privatePem);
    const decrypted = await decryptEnvelope(hybrid, rsaKey, rsaKeyId, pqKey);
    expect(decrypted.quarantine_id).toBe("q_hybrid_0123456789abcdef");
    await expect(decryptEnvelope(hybrid, rsaKey, rsaKeyId)).rejects.toThrow("needs the ML-KEM key");
    await expect(decryptEnvelope(hybrid, null, undefined, pqKey)).rejects.toThrow("an RSA decryption key is required");
    // The share of the hybrid item is not the item key.
    const share = await pqShareOf(hybrid, pqKey);
    expect(share).toHaveLength(32);
    await expect(deriveItemKey("ML-KEM-768", share, share)).rejects.toThrow("unsupported");
    await expect(deriveItemKey("RSA-OAEP-SHA256+ML-KEM-768", new Uint8Array(31), share)).rejects.toThrow("share length");
  });

  it("refuses a key that is not a recipient and a changed recipient entry", async () => {
    const other = pqKeyPair(new Uint8Array(64).fill(7));
    await expect(decryptEnvelope(pqOnly, null, undefined, { secretKey: other.secretKey, keyId: await pqKeyId(other.publicKey) })).rejects.toThrow("not a recipient");
    // The key id of a recipient with the key of another: ML-KEM gives another secret.
    await expect(decryptEnvelope(pqOnly, null, undefined, { secretKey: other.secretKey, keyId: stored.key_id })).rejects.toThrow("cannot open its share");

    const added = change(pqOnly, {
      pq_wrapped_keys: [...(pqOnly.encryption.pq_wrapped_keys ?? []), { ...pqOnly.encryption.pq_wrapped_keys?.[0], key_id: "0".repeat(64) }],
    });
    await expect(decryptEnvelope(added, null, undefined, pqKey)).rejects.toThrow("integrity check");
  });

  it("rejects invalid version 3 metadata", () => {
    const entry = pqOnly.encryption.pq_wrapped_keys?.[0];
    const invalid: EncryptedQuarantineEnvelope[] = [
      change(pqOnly, { key_wrap: "RSA-OAEP-SHA256" }),
      change(pqOnly, { wrapped_keys: hybrid.encryption.wrapped_keys }),
      change(pqOnly, { wrapped_key_b64: "AA==" }),
      change(pqOnly, { provider: { name: "fixture-inert", version: 1 } }),
      change(pqOnly, { aad: undefined }),
      change(pqOnly, { pq_wrapped_keys: [] }),
      change(pqOnly, { pq_wrapped_keys: Array.from({ length: 9 }, (_, index) => ({ ...entry, key_id: String(index).repeat(64) })) }),
      change(pqOnly, { pq_wrapped_keys: [entry, entry] }),
      change(pqOnly, { pq_wrapped_keys: [{ ...entry, key_id: "A".repeat(64) }] }),
      change(pqOnly, { pq_wrapped_keys: [{ ...entry, kem_ct_b64: "AA==" }] }),
      change(pqOnly, { pq_wrapped_keys: [{ ...entry, wrapped_key_b64: "AA==" }] }),
      change(pqOnly, { pq_wrapped_keys: [{ ...entry, extra: 1 }] }),
      change(pqOnly, { pq_wrapped_keys: [null] }),
      change(hybrid, { wrapped_keys: undefined }),
      change(hybrid, { pq_wrapped_keys: undefined }),
    ];
    for (const envelope of invalid) expect(() => validateEnvelope(envelope)).toThrow(DecryptError);
    expect(() => validateEnvelope(hybrid)).not.toThrow();
    expect(() => validateEnvelope({ ...copy(pqOnly), version: 4 })).toThrow("unsupported quarantine envelope version");
  });
});

describe("multi-recipient envelopes", () => {
  const multi = fixture<EncryptedQuarantineEnvelope>("q_multi_0123456789abcdef.envelope.json");
  const keyIds = fixture<Record<"primary" | "second" | "outsider", string>>(
    "recipient-key-ids.json",
  );
  const secondPem = readFileSync(new URL("quarantine-second-private.pem", FIXTURES), "utf8");
  const outsiderPem = readFileSync(new URL("quarantine-outsider-private.pem", FIXTURES), "utf8");
  const copy = (): EncryptedQuarantineEnvelope =>
    JSON.parse(JSON.stringify(multi)) as EncryptedQuarantineEnvelope;

  it("derives the same SPKI SHA-256 key id as the router", async () => {
    expect(await recipientKeyIdFromPem(privatePem)).toBe(keyIds.primary);
    expect(await recipientKeyIdFromPem(secondPem)).toBe(keyIds.second);
    expect(await recipientKeyIdFromPem(outsiderPem)).toBe(keyIds.outsider);
    await expect(recipientKeyIdFromPem("not a key")).rejects.toThrow(DecryptError);
  });

  it("decrypts with each recipient's key by picking its wrap", async () => {
    expect(multi.version).toBe(2);
    expect(multi.encryption.wrapped_keys?.map((entry) => entry.key_id)).toEqual([
      keyIds.primary,
      keyIds.second,
    ]);
    for (const pem of [privatePem, secondPem]) {
      const key = await importDecryptionKeyPem(pem);
      const decrypted = await decryptEnvelope(multi, key, await recipientKeyIdFromPem(pem));
      expect(decrypted.quarantine_id).toBe("q_multi_0123456789abcdef");
    }
  });

  it("fails clearly when the key is not a recipient or has no key id", async () => {
    const outsider = await importDecryptionKeyPem(outsiderPem);
    await expect(decryptEnvelope(multi, outsider, keyIds.outsider)).rejects.toThrow(
      "not a recipient",
    );
    const primary = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(multi, primary)).rejects.toThrow("recipient key id is required");
  });

  it("binds every recipient wrap into the AAD", async () => {
    const reordered = copy();
    reordered.encryption.wrapped_keys?.reverse();
    const key = await importDecryptionKeyPem(privatePem);
    await expect(decryptEnvelope(reordered, key, keyIds.primary)).rejects.toThrow(
      "integrity check",
    );
  });

  it.each([
    ["empty list", (e: EncryptedQuarantineEnvelope) => { e.encryption.wrapped_keys = []; }],
    ["duplicate key id", (e: EncryptedQuarantineEnvelope) => {
      const first = e.encryption.wrapped_keys?.[0];
      if (first) e.encryption.wrapped_keys = [first, first];
    }],
    ["uppercase key id", (e: EncryptedQuarantineEnvelope) => {
      const first = e.encryption.wrapped_keys?.[0];
      if (first) first.key_id = first.key_id.toUpperCase();
    }],
    ["extra entry field", (e: EncryptedQuarantineEnvelope) => {
      const first = e.encryption.wrapped_keys?.[0];
      if (first) Object.assign(first, { extra: "x" });
    }],
    ["single wrap alongside", (e: EncryptedQuarantineEnvelope) => {
      e.encryption.wrapped_key_b64 = "AAAA";
    }],
    ["provider block", (e: EncryptedQuarantineEnvelope) => {
      e.encryption.provider = { name: "kms", version: 1 };
    }],
    ["missing aad", (e: EncryptedQuarantineEnvelope) => { delete e.encryption.aad; }],
    ["version 1 with wrapped_keys", (e: EncryptedQuarantineEnvelope) => { e.version = 1; }],
    ["unknown version", (e: EncryptedQuarantineEnvelope) => { e.version = 3; }],
  ])("rejects malformed recipient metadata: %s", (_name, mutate) => {
    const tampered = copy();
    mutate(tampered);
    expect(() => validateEnvelope(tampered)).toThrow(DecryptError);
  });

  it("still decrypts single-key version 1 envelopes without a key id", async () => {
    const envelope = fixture<EncryptedQuarantineEnvelope>("q_retain_0123456789abcdef.envelope.json");
    expect(envelope.version).toBe(1);
    const key = await importDecryptionKeyPem(privatePem);
    expect((await decryptEnvelope(envelope, key)).quarantine_id).toBe("q_retain_0123456789abcdef");
    expect((await decryptEnvelope(envelope, key, keyIds.outsider)).quarantine_id).toBe(
      "q_retain_0123456789abcdef",
    );
  });
});
