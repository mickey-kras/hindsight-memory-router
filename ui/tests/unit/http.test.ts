import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fetchLiveness, fetchStats, listQueue } from "../../src/lib/api";
import { sendJson } from "../../src/lib/http";

const TOKENS = { read: "r".repeat(32), review: "", cleanup: "" };
const send = vi.fn<typeof fetch>();

beforeEach(() => {
  send.mockReset().mockImplementation(() => Promise.resolve(Response.json({ status: "alive" })));
  vi.stubGlobal("fetch", send);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const caches = () => send.mock.calls.map(([, init]) => init?.cache);

it("does not use the browser cache for admin reads", async () => {
  await listQueue(TOKENS);
  await fetchStats(TOKENS);
  await sendJson("/admin/intake/sources", null);
  await sendJson("/admin/intake/sources", null, undefined, true);
  expect(caches()).toEqual(["no-store", "no-store", "no-store", "no-store"]);
});

it("does not use the browser cache for the liveness check", async () => {
  await fetchLiveness();
  expect(caches()).toEqual(["no-store"]);
});

it("does not use the browser cache for writes, and keeps their options", async () => {
  await sendJson("/admin/quarantine/cleanup", "Bearer t", { method: "POST", body: "{}" });
  expect(send.mock.calls[0]?.[1]).toMatchObject({ cache: "no-store", method: "POST", body: "{}" });
});

it("lets a caller select a different cache mode", async () => {
  await sendJson("/admin/quarantine/stats", null, { cache: "reload" });
  expect(caches()).toEqual(["reload"]);
});
