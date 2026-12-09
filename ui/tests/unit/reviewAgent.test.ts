import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DecryptError } from "../../src/lib/quarantineCrypto";
import { decryptWithReviewAgent, decryptWithReviewAgentKeyId, REVIEW_AGENT_URL } from "../../src/lib/reviewAgent";
import type { DecryptedQuarantineObject, EncryptedQuarantineEnvelope } from "../../src/lib/types";

const fixtures = new URL("../fixtures/", import.meta.url);
const envelope = JSON.parse(
  readFileSync(new URL("q_provider_0123456789abcdef.envelope.json", fixtures), "utf8"),
) as EncryptedQuarantineEnvelope;
const decrypted: DecryptedQuarantineObject = {
  quarantine_id: "q_provider_0123456789abcdef",
  created_at: "2026-09-16T18:25:46.000000+00:00",
  reason: "suspicious_content",
  payload: { action: "security_event" },
};

afterEach(() => vi.unstubAllGlobals());

describe("local review agent", () => {
  it("allows the fixed loopback origin in the shipped and example CSP", () => {
    const origin = new URL(REVIEW_AGENT_URL).origin;
    const directive = `connect-src 'self' ${origin}`;
    const html = readFileSync(new URL("../../index.html", import.meta.url), "utf8");
    const deployment = readFileSync(new URL("../../README.md", import.meta.url), "utf8");
    expect(html).toContain(directive);
    expect(deployment).toContain(directive);
  });

  it("verifies an agent-reviewed provider envelope without sending router tokens", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ decrypted }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    expect(await decryptWithReviewAgent(envelope, "s".repeat(32))).toEqual(decrypted);
    const [url, options] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(REVIEW_AGENT_URL);
    expect(new Headers(options.headers).get("Authorization")).toBe(`Bearer ${"s".repeat(32)}`);
    expect(JSON.parse(options.body as string)).toEqual({ envelope });
    expect(options.credentials).toBe("omit");
  });

  it("rejects missing credentials without contacting the agent", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    await expect(decryptWithReviewAgent(envelope, "")).rejects.toThrow(DecryptError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects an unavailable or unauthorized agent", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 403 })));
    await expect(decryptWithReviewAgent(envelope, "s".repeat(32))).rejects.toThrow("rejected");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    await expect(decryptWithReviewAgent(envelope, "s".repeat(32))).rejects.toThrow("unavailable");
  });

  it("explains when the agent's key is not a recipient of the item", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ error: "review_key_not_recipient" }), { status: 422 },
    )));
    await expect(decryptWithReviewAgent(envelope, "s".repeat(32))).rejects.toThrow(
      "not a recipient",
    );
    for (const body of [JSON.stringify({ error: "review_decrypt_failed" }), "not json"]) {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(body, { status: 422 })));
      await expect(decryptWithReviewAgent(envelope, "s".repeat(32))).rejects.toThrow("rejected");
    }
  });

  it("forwards multi-recipient envelopes and verifies the agent's object", async () => {
    const multi = JSON.parse(
      readFileSync(new URL("q_multi_0123456789abcdef.envelope.json", fixtures), "utf8"),
    ) as EncryptedQuarantineEnvelope;
    const multiDecrypted: DecryptedQuarantineObject = {
      quarantine_id: "q_multi_0123456789abcdef",
      created_at: "2026-12-01T09:00:00.000000+00:00",
      reason: "suspicious_content",
      writer_id: "main",
      payload: { action: "retain", items: [{ content: "multi-recipient evidence" }] },
    };
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(new Response(
      JSON.stringify({ decrypted: multiDecrypted }), { status: 200 },
    )));
    vi.stubGlobal("fetch", fetchMock);
    expect(await decryptWithReviewAgent(multi, "s".repeat(32))).toEqual(multiDecrypted);
    const [, options] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(JSON.parse(options.body as string)).toEqual({ envelope: multi });

    // A hybrid item: the share that the security key opened goes with the envelope.
    await decryptWithReviewAgentKeyId(multi, "s".repeat(32), new Uint8Array(32).fill(1));
    const [, withShare] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(JSON.parse(withShare.body as string)).toEqual({ envelope: multi, pq_share_b64: btoa("\u0001".repeat(32)) });
  });

  it("rejects incorrect digest, metadata or response shape", async () => {
    for (const value of [
      { ...decrypted, payload: { altered: true } },
      { ...decrypted, reason: "auth_failed" },
      { junk: true },
    ]) {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
        JSON.stringify({ decrypted: value }), { status: 200 },
      )));
      await expect(decryptWithReviewAgent(envelope, "s".repeat(32))).rejects.toThrow(DecryptError);
    }
  });

  it("rejects envelope metadata mismatch after the reviewed object's digest passes", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ decrypted }), { status: 200 },
    )));
    await expect(decryptWithReviewAgent(
      { ...envelope, reason: "auth_failed" }, "s".repeat(32),
    )).rejects.toThrow("metadata mismatch");
  });
});
