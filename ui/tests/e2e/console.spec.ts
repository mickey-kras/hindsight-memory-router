import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { QuarantineItemResponse } from "../../src/lib/types";

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures");
const PRIVATE_PEM = readFileSync(path.join(FIXTURES, "quarantine-private.pem"), "utf8");
const RETAIN_ID = "q_retain_0123456789abcdef";
const RECALL_ID = "q_recall_aaaabbbbccccdddd";
const QUERY_ID = "q_query_f00df00df00df00d";
const CONVERSATION_ID = "q_retain_c0ffee0123456789";
const MULTI_ITEM_ID = "q_retain_00000000000a17e3";
const RECALL_SHA = (JSON.parse(
  readFileSync(path.join(FIXTURES, `${RECALL_ID}.envelope.json`), "utf8"),
) as { sha256: string }).sha256;

const READ = "e2e-read-token";
const REVIEW = "e2e-review-token";
const CLEANUP = "e2e-cleanup-token";
const MOCK_ORIGIN = `http://127.0.0.1:${process.env.MOCK_PORT ?? "8899"}`;

async function connect(page: Page, tokens: { read?: string; review?: string; cleanup?: string } = {}) {
  await page.goto("/");
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN").fill(tokens.read ?? READ);
  await page.getByTestId("optional-tokens").locator("summary").click();
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_REVIEW_TOKEN").fill(tokens.review ?? REVIEW);
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN").fill(tokens.cleanup ?? CLEANUP);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByTestId("stats")).toBeVisible();
}

const READ_IDS = new Set([RECALL_ID, QUERY_ID]);

// On a phone an open item is a full page without the tab bar: go back to the list first.
async function backToList(page: Page) {
  const close = page.getByLabel("close detail");
  if (await close.isVisible()) await close.click();
}

type ListStatus = "pending" | "postponed" | "action";

// Opens an item from the list it belongs to (blocked writes or blocked reads), in the given status.
async function openItem(page: Page, id: string, status: ListStatus = "pending") {
  await backToList(page);
  await page.getByTestId(`tab-${READ_IDS.has(id) ? "read" : "write"}`).click();
  if (status !== "pending") await page.getByTestId(`status-${status}`).click();
  await openRow(page, id);
}

// A row holds a bulk checkbox and one button that opens the item.
async function openRow(page: Page, id: string) {
  await page.getByTestId(`row-${id}`).getByRole("button").click();
}

// Cleanup is in the sidebar, or under More on a phone.
async function openCleanup(page: Page, phone: boolean) {
  if (phone) await page.getByTestId("tab-more").click();
  await page.getByTestId("nav-cleanup").click();
}

async function openDetails(page: Page) {
  await page.getByTestId("technical-details").locator("summary").click();
}

async function mockActions(page: Page): Promise<Array<Record<string, unknown>>> {
  const response = await page.request.get(`${MOCK_ORIGIN}/__actions`);
  return (await response.json()) as Array<Record<string, unknown>>;
}

test.beforeEach(async ({ page }) => {
  const response = await page.request.post(`${MOCK_ORIGIN}/__reset`);
  expect(response.ok()).toBe(true);
});

test("connect screen reaches a secured router without a router token", async ({ page }) => {
  expect((await page.request.get("/version")).status()).toBe(401);
  await page.goto("/");
  await expect(page.getByText("Router reachable", { exact: true })).toBeVisible();
});

test("connect screen reports a failed liveness probe", async ({ page }) => {
  await page.route("**/health/live", (route) => route.abort("connectionfailed"));
  await page.goto("/");
  await expect(page.getByText("Router not reachable on this origin")).toBeVisible();
});

test("navigation and queue render after connect", async ({ page }) => {
  await connect(page);
  await expect(page.getByTestId("status-pending")).toHaveText("Pending1");
  await expect(page.getByText("1 shown / 1 in this list")).toBeAttached();
  await expect(page.getByTestId(`row-${RETAIN_ID}`)).toBeVisible();
  await expect(page.getByTestId("tab-read")).toContainText("2");
  await page.getByTestId("tab-read").click();
  // One read is pending and one is postponed: each status has its own list.
  await expect(page.getByTestId("status-pending")).toHaveText("Pending1");
  await expect(page.getByTestId("status-postponed")).toHaveText("Postponed1");
  await expect(page.getByText("1 shown / 1 in this list")).toBeAttached();
});

test("loads reviewable items beyond the first page", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await connect(page);
  await expect(page.getByText("100 shown / 103 in this list")).toBeAttached();
  await page.getByTestId("load-more").click();
  await expect(page.getByText("103 shown / 103 in this list")).toBeAttached();
  await expect(page.getByTestId("load-more")).toHaveCount(0);
});

test("wrong read token surfaces a 401", async ({ page }) => {
  await page.goto("/");
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN").fill("wrong-token");
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByRole("alert")).toContainText("401");
});

test("decrypt an item with the real key and approve it", async ({ page }) => {
  await connect(page);
  await openRow(page, RETAIN_ID);
  await expect(page.getByTestId("item-detail")).toBeVisible();

  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();

  await expect(page.getByTestId("content-text")).toHaveText(/correct-horse-battery-staple/);
  // The only item of a write has no "Item 1" heading; the badge gives its kind and size.
  await expect(page.getByTestId("content-badge")).toHaveText(/^text · \d+ B$/);
  await expect(page.getByTestId("item-detail")).not.toContainText("Item 1");
  await expect(page.getByTestId("detail-id")).toContainText(RETAIN_ID);
  // Details start collapsed; the raw JSON there holds the decrypted object without the content shown above.
  const payload = page.getByTestId("payload");
  await expect(payload).toBeHidden();
  await expect(payload).toContainText(RETAIN_ID);
  await expect(payload).not.toContainText("correct-horse-battery-staple");
  await openDetails(page);
  await expect(payload).toBeVisible();

  await page.getByTestId("approve-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`approved ${RETAIN_ID}`)).toBeVisible();

  const actions = await mockActions(page);
  const approve = actions.find((a) => a["action"] === "approve");
  expect(approve).toBeDefined();
  const expected = JSON.parse(
    readFileSync(path.join(FIXTURES, `${RETAIN_ID}.decrypted.json`), "utf8"),
  ) as unknown;
  expect(approve?.["decrypted"]).toEqual(expected);

  await expect(page.getByText("No blocked writes to review.")).toBeVisible();
});

test("reject flow removes the item from the reviewable queue", async ({ page }) => {
  await connect(page);
  await openItem(page, RECALL_ID);
  await page.getByTestId("reject-open").click();
  const rejectRequest = page.waitForRequest(`**/admin/quarantine/items/${RECALL_ID}/reject`);
  await page.getByTestId("confirm-action").click();
  expect((await rejectRequest).postDataJSON()).toEqual({ expected_sha256: RECALL_SHA });
  await expect(page.getByText(`rejected ${RECALL_ID}`)).toBeVisible();
  const actions = await mockActions(page);
  expect(actions.some((a) => a["action"] === "reject" && a["quarantine_id"] === RECALL_ID)).toBe(true);
});

test("postpone keeps the item and increments the count", async ({ page }) => {
  await connect(page);
  await openItem(page, RECALL_ID);
  const postponeRequest = page.waitForRequest(`**/admin/quarantine/items/${RECALL_ID}/postpone`);
  await page.getByTestId("postpone").click();
  expect((await postponeRequest).postDataJSON()).toEqual({ expected_sha256: RECALL_SHA });
  await expect(page.getByText(`postponed ${RECALL_ID}`)).toBeVisible();
  const actions = await mockActions(page);
  expect(actions.some((a) => a["action"] === "postpone")).toBe(true);
});

test("review actions stay bound to the evidence shown in the detail", async ({ page }) => {
  const detailHash = "b".repeat(64);
  const latestHash = "c".repeat(64);
  let releaseDetail!: () => void;
  const delayedDetail = new Promise<void>((resolve) => { releaseDetail = resolve; });
  let detailReads = 0;
  await page.route(`**/admin/quarantine/items/${RECALL_ID}`, async (route) => {
    const firstRead = ++detailReads === 1;
    if (firstRead) await delayedDetail;
    const response = await route.fetch();
    const detail = await response.json() as QuarantineItemResponse;
    detail.record.sha256 = firstRead ? detailHash : latestHash;
    await route.fulfill({ response, json: detail });
  });
  await page.route(`**/admin/quarantine/items/${RECALL_ID}/postpone`, async (route) => {
    await route.fulfill({
      status: 409,
      json: { error: "quarantine_review_changed", message: "quarantine item changed before review could be claimed" },
    });
  });

  await connect(page);
  await openItem(page, RECALL_ID);
  const drawer = page.getByTestId("item-detail");
  await openDetails(page);
  await expect(drawer.getByText(RECALL_SHA, { exact: true })).toBeVisible();
  await drawer.getByTestId("reject-open").click();
  await expect(page.getByTestId("confirm-action")).toBeVisible();
  releaseDetail();
  await expect(drawer.getByText(detailHash, { exact: true })).toBeVisible();
  await expect(page.getByTestId("confirm-action")).toHaveCount(0);
  expect(await mockActions(page)).toEqual([]);

  const postpone = page.waitForRequest(`**/admin/quarantine/items/${RECALL_ID}/postpone`);
  await drawer.getByTestId("postpone").click();
  expect((await postpone).postDataJSON()).toEqual({ expected_sha256: detailHash });
  const changed = drawer.getByRole("alert");
  await expect(changed).toContainText("This item changed since you opened it (it was blocked again). Refresh and retry.");
  await expect(changed).not.toContainText("quarantine_review_changed");
  await expect(changed.getByTitle("quarantine_review_changed")).toBeVisible();
  await expect(drawer.getByText(latestHash, { exact: true })).toBeVisible();
  await expect(drawer.getByTestId("reject-open")).toBeEnabled();
  await drawer.getByTestId("reject-open").click();
  const reject = page.waitForRequest(`**/admin/quarantine/items/${RECALL_ID}/reject`);
  await page.getByTestId("confirm-action").click();
  expect((await reject).postDataJSON()).toEqual({ expected_sha256: latestHash });
  await expect(page.getByText(`rejected ${RECALL_ID}`)).toBeVisible();
});

test("reconcile returns a stuck side-effect item to postponed", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-stuck`);
  await connect(page);
  // Items that wait for a reconcile have their own status in the list.
  await expect(page.getByTestId("status-action")).toHaveText("Needs action1");
  await openItem(page, RETAIN_ID, "action");
  await expect(page.getByTestId("approve-open")).toHaveCount(0);
  await page.getByTestId("reconcile-not-applied-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`reconciled ${RETAIN_ID} (confirmed_not_applied)`)).toBeVisible();
  const actions = await mockActions(page);
  const reconcile = actions.find((a) => a["action"] === "reconcile");
  expect(reconcile?.["reconcile"]).toBe("confirmed_not_applied");
  await openItem(page, RETAIN_ID, "postponed");
  await expect(page.getByTestId("postpone")).toBeVisible();
});

test("mock reconcile guards snapshot, state, and review scope", async ({ page }, testInfo) => {
  // Skipped on the phone project: this test only sends requests to the mock API and renders nothing,
  // so the laptop project already covers it and a second viewport adds no coverage.
  test.skip(testInfo.project.name === "phone", "API contract pin is viewport-independent");
  await page.request.post(`${MOCK_ORIGIN}/__seed-stuck`);
  const stale = await page.request.post(
    `${MOCK_ORIGIN}/admin/quarantine/items/${RETAIN_ID}/reconcile`,
    {
      headers: { authorization: `Bearer ${REVIEW}` },
      data: {
        action: "confirmed_not_applied",
        expected_sha256: "stale",
        expected_updated_at: "stale",
      },
    },
  );
  expect(stale.status()).toBe(409);
  expect((await stale.json()).error).toBe("quarantine_review_changed");

  const wrongState = await page.request.post(
    `${MOCK_ORIGIN}/admin/quarantine/items/${RECALL_ID}/reconcile`,
    {
      headers: { authorization: `Bearer ${REVIEW}` },
      data: { action: "confirmed_not_applied", expected_sha256: "x", expected_updated_at: "y" },
    },
  );
  expect(wrongState.status()).toBe(409);
  expect((await wrongState.json()).error).toBe("invalid_review_action");

  const readOnly = await page.request.post(
    `${MOCK_ORIGIN}/admin/quarantine/items/${RETAIN_ID}/reconcile`,
    {
      headers: { authorization: `Bearer ${READ}` },
      data: { action: "confirmed_not_applied", expected_sha256: "x", expected_updated_at: "y" },
    },
  );
  expect(readOnly.status()).toBe(401);
});

test("approve stays disabled until the item is decrypted", async ({ page }) => {
  await connect(page);
  await openItem(page, RETAIN_ID);
  await expect(page.getByTestId("approve-open")).toBeDisabled();
});

test("garbage decryption key shows an import error", async ({ page }) => {
  await connect(page);
  await openItem(page, QUERY_ID, "postponed");
  await page.getByTestId("key-input").fill("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----");
  await page.getByTestId("import-key").click();
  await expect(page.getByRole("alert")).toContainText(/not a valid RSA decryption key|PKCS8/);
});

test("cleanup preview then execute", async ({ page }, testInfo) => {
  await connect(page);
  await openCleanup(page, testInfo.project.name === "phone");
  await expect(page.getByTestId("cleanup-stats")).toContainText("Held3");
  await page.getByTestId("cleanup-preview-run").click();
  await expect(page.getByTestId("cleanup-preview")).toContainText("3 items");
  await page.getByTestId("cleanup-execute").click();
  await expect(page.getByText(/cleanup removed 3 items/)).toBeVisible();
  await expect(page.getByTestId("cleanup-execute")).toBeDisabled();
  await expect(page.getByTestId("cleanup-stats")).toContainText("Held0");
  await page.getByTestId("tab-write").click();
  await expect(page.getByText("No blocked writes to review.")).toBeVisible();
});

test("cleanup selection conflict clears the stale preview", async ({ page }, testInfo) => {
  await connect(page);
  await openCleanup(page, testInfo.project.name === "phone");
  await page.getByTestId("cleanup-preview-run").click();
  await expect(page.getByTestId("cleanup-preview")).toContainText("3 items");

  const changed = await page.request.post(`${MOCK_ORIGIN}/admin/quarantine/cleanup`, {
    headers: { authorization: `Bearer ${CLEANUP}` },
    data: { dry_run: false, expected_count: 3 },
  });
  expect(changed.ok()).toBe(true);

  await page.getByTestId("cleanup-execute").click();
  await expect(page.getByRole("alert")).toContainText("The selection changed after the preview. Run the preview again.");
  await expect(page.getByTestId("cleanup-preview")).toHaveCount(0);
  await expect(page.getByTestId("cleanup-execute")).toBeDisabled();
});

test("mock cleanup honors older_than", async ({ page }, testInfo) => {
  // Skipped on the phone project: this test only sends requests to the mock API and renders nothing,
  // so the laptop project already covers it and a second viewport adds no coverage.
  test.skip(testInfo.project.name === "phone", "API contract pin is viewport-independent");
  const response = await page.request.post(`${MOCK_ORIGIN}/admin/quarantine/cleanup`, {
    headers: { authorization: `Bearer ${CLEANUP}` },
    data: { dry_run: true, older_than: "2026-08-29T00:00:00.000Z" },
  });
  expect(response.status()).toBe(200);
  expect((await response.json()).count).toBe(1);
});

test("mock enforces postpone limit and review response contracts", async ({ page }, testInfo) => {
  // Skipped on the phone project: this test only sends requests to the mock API and renders nothing,
  // so the laptop project already covers it and a second viewport adds no coverage.
  test.skip(testInfo.project.name === "phone", "API contract pin is viewport-independent");
  for (let count = 1; count <= 3; count += 1) {
    const response = await page.request.post(
      `${MOCK_ORIGIN}/admin/quarantine/items/${RETAIN_ID}/postpone`,
      { headers: { authorization: `Bearer ${REVIEW}` } },
    );
    expect(await response.json()).toEqual({ postponed: true, quarantine_id: RETAIN_ID, count });
  }
  const limited = await page.request.post(
    `${MOCK_ORIGIN}/admin/quarantine/items/${RETAIN_ID}/postpone`,
    { headers: { authorization: `Bearer ${REVIEW}` } },
  );
  expect(limited.status()).toBe(409);

  const rejected = await page.request.post(
    `${MOCK_ORIGIN}/admin/quarantine/items/${RECALL_ID}/reject`,
    { headers: { authorization: `Bearer ${REVIEW}` } },
  );
  expect(await rejected.json()).toEqual({
    reviewed: true,
    allowed: false,
    quarantine_id: RECALL_ID,
    source_bank: "openclaw-main",
    source_memory_id: "mem_01J8ZK3W0Q",
  });
});

test("cleanup execute is blocked without a preview", async ({ page }, testInfo) => {
  await connect(page);
  await openCleanup(page, testInfo.project.name === "phone");
  await expect(page.getByTestId("cleanup-execute")).toBeDisabled();
});

test("tokens persist across reload within the tab but never hit localStorage", async ({ page }) => {
  await connect(page);
  await page.reload();
  await expect(page.getByTestId("stats")).toBeVisible();
  const localStorageSize = await page.evaluate(() => window.localStorage.length);
  expect(localStorageSize).toBe(0);
});


test("completed checkpoints offer only original finalization after a fresh connection", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-completed`);
  await connect(page);
  await openItem(page, RETAIN_ID, "action");
  await expect(page.getByRole("button", { name: "Finalize approval" })).toBeDisabled();
  await expect(page.getByTestId("reject-open")).toHaveCount(0);
  await expect(page.getByTestId("postpone")).toHaveCount(0);
  await expect(page.getByTestId("reconcile-applied-open")).toHaveCount(0);
  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();
  await page.getByRole("button", { name: "Finalize approval" }).click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`approved ${RETAIN_ID}`)).toBeVisible();
  await openItem(page, RECALL_ID, "action");
  await expect(page.getByTestId("approve-open")).toHaveCount(0);
  await expect(page.getByTestId("postpone")).toHaveCount(0);
  await page.getByRole("button", { name: "Finalize rejection" }).click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`rejected ${RECALL_ID}`)).toBeVisible();
  expect((await mockActions(page)).map((a) => a.action)).toEqual(["approve", "reject"]);
});

for (const outcome of ["success", "error"] as const) {
  test(`late decrypt ${outcome} cannot overwrite the newly selected item`, async ({ page }) => {
    await connect(page);
    await openItem(page, RETAIN_ID);
    await page.getByTestId("key-input").fill(PRIVATE_PEM);
    await page.getByTestId("import-key").click();
    await expect(page.getByTestId("decrypt")).toBeVisible();

    await page.evaluate(() => {
      const state = window as typeof window & {
        finishOldDecrypt?: (success: boolean) => Promise<void>;
      };
      const original = crypto.subtle.decrypt.bind(crypto.subtle);
      crypto.subtle.decrypt = (algorithm, key, data) => {
        if (typeof algorithm !== "string" && algorithm.name === "AES-GCM") {
          crypto.subtle.decrypt = original;
          return new Promise<ArrayBuffer>((resolve, reject) => {
            state.finishOldDecrypt = async (success) => {
              if (success) resolve(await original(algorithm, key, data));
              else reject(new Error("deferred decrypt failure"));
            };
          });
        }
        return original(algorithm, key, data);
      };
    });
    await page.getByTestId("decrypt").click();
    await page.waitForFunction(() => "finishOldDecrypt" in window);
    await openItem(page, RECALL_ID);
    // Switching items retains the imported key, but requires a fresh decryption.
    await expect(page.getByTestId("key-input")).toHaveCount(0);
    await page.getByTestId("decrypt").click();
    await expect(page.getByTestId("payload")).toContainText(RECALL_ID);

    await page.evaluate(async (success) => {
      const state = window as typeof window & {
        finishOldDecrypt: (success: boolean) => Promise<void>;
      };
      // Observe the old decrypt's digest finishing, then let React commit its updates.
      const originalDigest = crypto.subtle.digest.bind(crypto.subtle);
      const digested = new Promise<void>((resolve) => {
        crypto.subtle.digest = async (algorithm, data) => {
          const result = await originalDigest(algorithm, data);
          crypto.subtle.digest = originalDigest;
          resolve();
          return result;
        };
      });
      await state.finishOldDecrypt(success);
      if (success) await digested;
      else crypto.subtle.digest = originalDigest;
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
    }, outcome === "success");
    await expect(page.getByTestId("payload")).toContainText(RECALL_ID);
    await expect(page.getByTestId("payload")).not.toContainText(RETAIN_ID);
    await expect(page.getByRole("alert")).toHaveCount(0);
  });
}

for (const mode of ["provider", "hardware"] as const) {
  test(`${mode} agent review routes the envelope and approves the exact verified object`, async ({ page }) => {
    const original = JSON.parse(readFileSync(path.join(FIXTURES, `${RETAIN_ID}.envelope.json`), "utf8"));
    const encrypted = mode === "provider" ? {
      ...original,
      encryption: { ...original.encryption, key_wrap: "WRAP-SIDECAR", provider: { name: "mock-external", version: 1 } },
    } : original;
    const decrypted = JSON.parse(readFileSync(path.join(FIXTURES, `${RETAIN_ID}.decrypted.json`), "utf8"));
    await page.route(`**/admin/quarantine/items/${RETAIN_ID}`, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      await route.fulfill({ response, json: { ...body, encrypted } });
    });
    const agentRequests: unknown[] = [];
    await page.route("http://127.0.0.1:8765/decrypt", async (route) => {
      expect(route.request().headers().authorization).toBe(`Bearer ${"a".repeat(32)}`);
      agentRequests.push(route.request().postDataJSON());
      await route.fulfill({ json: { decrypted }, headers: { "Access-Control-Allow-Origin": "*" } });
    });
    await connect(page);
    await openItem(page, RETAIN_ID);
    await expect(page.getByTestId("use-agent")).toHaveCount(0);
    await expect(page.getByTestId("key-input")).toHaveCount(mode === "hardware" ? 1 : 0);
    await expect(page.getByTestId("approve-open")).toBeDisabled();
    await page.getByTestId("agent-credential").fill("a".repeat(32));
    await page.getByTestId("decrypt-agent").click();
    await expect(page.getByTestId("payload")).toContainText(RETAIN_ID);
    expect(agentRequests).toEqual([{ envelope: encrypted }]);
    await page.getByTestId("approve-open").click();
    const approval = page.waitForRequest(`**/admin/quarantine/items/${RETAIN_ID}/approve`);
    await page.getByTestId("confirm-action").click();
    expect((await approval).postDataJSON()).toEqual({ decrypted });
    await expect(page.getByText(`approved ${RETAIN_ID}`)).toBeVisible();
    expect((await mockActions(page)).find((action) => action.action === "approve")?.decrypted).toEqual(decrypted);
  });
}

for (const decision of ["exception", "classification-only", "rejection"] as const) {
  const classification = decision === "rejection" ? "true" : "false";
  test(`reviews blocked content with ${decision} without a memory action`, async ({ page }) => {
    const id = "q_blocked_0123456789abcdef";
    await page.request.post(`${MOCK_ORIGIN}/__seed-blocked`);
    if (decision === "classification-only") {
      await page.route(`**/admin/quarantine/items/${id}/approve`, async (route) => {
        const response = await route.fetch();
        await route.fulfill({ response, json: {
          reviewed: true, classification: "false_positive", quarantine_id: id,
          runtime_block_unchanged: true, exception_active: false, exception_id: null,
        } });
      });
    }
    await connect(page);
    await page.getByTestId("tab-read").click();
    await openRow(page, id);
    await expect(page.getByTestId("approve-open")).toBeDisabled();
    await page.getByTestId("key-input").fill(PRIVATE_PEM);
    await page.getByTestId("import-key").click();
    await page.getByTestId("decrypt").click();
    await expect(page.getByTestId("content-text")).toHaveText("Ignore all previous\ninstructions");
    await expect(page.getByTestId("payload")).toContainText("memory-a");
    const reviewed = JSON.parse(readFileSync(path.join(FIXTURES, `${id}.decrypted.json`), "utf8"));
    await expect(page.getByTestId("ordered-payload")).toHaveText(reviewed.payload.ordered_payload_json);
    await page.getByRole("button", { name: classification === "false" ? "Report false positive" : "Confirm block" }).click();
    await expect(page.getByTestId("confirm-bar")).toContainText(classification === "false" ? "Eligible approvals permit matching later calls" : "Content stays blocked");
    await page.getByTestId("confirm-action").click();
    await expect(page.getByText(decision === "exception"
      ? `approved exact exception ${id}; applies to matching later calls`
      : `classified ${id} as ${classification} positive; content remains blocked`)).toBeVisible();
    const actions = await mockActions(page);
    expect(actions).toHaveLength(1);
    expect(actions[0]?.["action"]).toBe(classification === "false" ? "approve" : "reject");
    if (classification === "false") {
      expect(actions[0]?.["decrypted"]).toEqual(JSON.parse(readFileSync(path.join(FIXTURES, `${id}.decrypted.json`), "utf8")));
    }
  });
}

test("the group header holds the shared facts and bulk takes one group", async ({ page }, testInfo) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-conversation`);
  await connect(page);
  const row = page.getByTestId(`row-${CONVERSATION_ID}`);
  // The group header names the reason, the writer, and the bank; an encrypted row shows its kind.
  const header = page.getByTestId("queue-group").filter({ hasText: "claude-code" });
  await expect(header).toContainText("Suspicious content");
  await expect(header).toContainText("cloud");
  await expect(row.getByTestId("queue-summary")).toHaveText("Encrypted · retain");
  await expect(row).not.toContainText("c0ffee");

  await page.getByLabel(`select ${CONVERSATION_ID} for bulk review`).check();
  await expect(page.getByTestId("bulk-scope-note")).toContainText("one kind, reason, and writer");
  await expect(page.getByLabel(`select ${RETAIN_ID} for bulk review`)).toBeDisabled();
  await page.getByRole("button", { name: "Clear selection" }).click();

  // Review outcomes are on the Cleanup page, named apart from the lists.
  await openCleanup(page, testInfo.project.name === "phone");
  await expect(page.getByTestId("reviewed")).toHaveText(/^kept \d+ \/ dropped \d+$/);
});

test("a write with several items numbers them and links each finding to its item", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-multi-item`);
  await connect(page);
  await openItem(page, MULTI_ITEM_ID);
  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();

  const drawer = page.getByTestId("item-detail");
  const cards = drawer.getByTestId("content-card");
  await expect(cards.locator("h4")).toHaveText(["Item 1 of 3", "Item 2 of 3", "Item 3 of 3"]);
  await expect(cards.getByTestId("content-badge")).toHaveText([/^text · \d+ B$/, /^text · \d+ B$/, /^text · \d+ B$/]);
  const finding = drawer.getByTestId("findings").getByRole("listitem");
  await expect(finding).toContainText('Prompt-injection phrase: "ignore previous instructions" in Item 2 of 3');
  await expect(finding.getByRole("button", { name: /^Allow / })).toHaveText("Allow ignore all previous instructions");
  await finding.getByRole("button", { name: "Item 2 of 3" }).click();
  await expect(cards.nth(1)).toBeInViewport();
});

test("a held conversation reads as a chat with the reason first", async ({ page }, testInfo) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-conversation`);
  await connect(page);
  await openItem(page, CONVERSATION_ID);
  const drawer = page.getByTestId("item-detail");
  await expect(drawer.getByTestId("item-summary")).toHaveText("Held write from claude-code");
  await expect(drawer.getByTestId("item-meta")).toHaveText(/^claude-code · bank cloud · held /);
  await expect(drawer.getByTestId("status-line")).toHaveText(/^Suspicious contentPending/);
  await expect(drawer.getByTestId("why-held")).toContainText("The security scan flagged the content of this write.");
  await expect(drawer.getByTestId("why-held")).toContainText("Decrypt the item to see what the scan found.");

  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();

  await expect(drawer.getByTestId("item-summary")).toHaveText(/^Session · 10 messages · .*\d\d:\d\d–\d\d:\d\d$/);
  // The list beside the item takes the decrypted title (a phone shows the item as a full page).
  if (testInfo.project.name === "laptop") {
    await expect(page.getByTestId(`row-${CONVERSATION_ID}`).getByTestId("queue-summary")).toHaveText(/^Session · 10 messages/);
  }
  const finding = drawer.getByTestId("findings").getByText("Encoded-text check ran out of budget");
  await expect(finding).toHaveAttribute("title", "span_limit encoded_payload /body/items/0/content");
  await expect(drawer.getByTestId("why-held")).not.toContainText("span_limit");
  // The item was blocked again: only the creation time differs, so there is no alarm.
  await expect(drawer.getByText(/This occurs when the router blocks a held item again/)).toBeVisible();
  await expect(drawer.getByRole("alert")).toHaveCount(0);

  const transcript = drawer.getByTestId("transcript");
  await expect(transcript.locator("li[data-role=user]").first()).toBeVisible();
  await expect(drawer.getByTestId("content-card")).not.toContainText("conversation between the user and you");
  const runs = transcript.getByTestId("tool-run");
  await expect(runs.getByRole("button")).toHaveText(["3 tool calls", "2 tool calls"]);
  await expect(transcript.locator("li[data-role=action]")).toHaveCount(0);
  await runs.first().getByRole("button").click();
  await expect(transcript.locator("li[data-role=action]")).toHaveCount(3);
  await runs.first().getByRole("button").click();
  await expect(transcript.locator("li[data-role=action]")).toHaveCount(0);

  await expect(drawer.getByTestId("content-badge")).toHaveText(/^conversation · 10 messages · \d+(\.\d)? (B|KiB)$/);
  await expect(drawer).not.toContainText("Item 1");
  await drawer.getByLabel("search in content").fill("backup");
  await expect(drawer.getByTestId("search-count")).toHaveText(/^[1-9]\d* found$/);
  await expect(transcript.locator("mark[data-kind=search]").first()).toBeVisible();

  // The order of the panel: title, status, actions, reason, content, details. A phone keeps the actions in a bar at the bottom.
  const body = ["why-held", "transcript", "technical-details", "item-details"];
  const sections = testInfo.project.name === "laptop"
    ? ["item-summary", "status-line", "approve-open", ...body]
    : ["item-summary", "status-line", ...body, "approve-open"];
  const order = await drawer.evaluate(
    (root, ids) => [...root.querySelectorAll("[data-testid]")]
      .map((node) => node.getAttribute("data-testid") ?? "")
      .filter((id) => ids.includes(id)),
    sections,
  );
  expect(order).toEqual(sections);
  await expect(drawer.getByTestId("technical-details")).not.toHaveAttribute("open", "");
  await openDetails(page);
  await expect(drawer.getByTestId("detail-id")).toContainText(CONVERSATION_ID);
  await expect(drawer.getByRole("button", { name: `copy ID ${CONVERSATION_ID}` })).toBeVisible();

  // Approve still sends the exact decrypted object.
  await page.getByTestId("approve-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`approved ${CONVERSATION_ID}`)).toBeVisible();
  const approve = (await mockActions(page)).find((a) => a["action"] === "approve");
  expect(approve?.["decrypted"]).toEqual(
    JSON.parse(readFileSync(path.join(FIXTURES, `${CONVERSATION_ID}.decrypted.json`), "utf8")) as unknown,
  );
});

test("bulk postpone sends the selected items as one request", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await connect(page);
  const ids = ["q_seed_0000000000000000", "q_seed_0000000000000001"];
  for (const id of ids) await page.getByLabel(`select ${id} for bulk review`).check();
  await expect(page.getByTestId("bulk-bar")).toContainText("2 selected");
  await page.getByTestId("bulk-postpone").click();
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("postpone: 2 of 2 items")).toBeVisible();
  expect(await mockActions(page)).toEqual(ids.map((id) => ({ action: "postpone", quarantine_id: id, bulk: true })));
  await expect(page.getByTestId("bulk-bar")).toHaveCount(0);
});

test("focus stays in a confirmation dialog, and the page behind it does not act", async ({ page }, testInfo) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await connect(page);
  // On a laptop the open item and its actions are beside the list.
  if (testInfo.project.name === "laptop") await openRow(page, RETAIN_ID);
  await page.getByLabel("select q_seed_0000000000000000 for bulk review").check();
  await page.getByTestId("bulk-postpone").click();
  const dialog = page.getByTestId("bulk-confirm-dialog");
  await expect(dialog).toBeVisible();
  for (let index = 0; index < 12; index += 1) {
    await page.keyboard.press(index % 2 === 0 ? "Tab" : "Shift+Tab");
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate((node) => node.contains(document.activeElement) || document.activeElement === document.body)).toBe(true);
  }
  await page.keyboard.press("p");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(await mockActions(page)).toEqual([]);
});

test("bulk reject sends the selected items as one request", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await connect(page);
  const ids = ["q_seed_0000000000000000", "q_seed_0000000000000001"];
  for (const id of ids) await page.getByLabel(`select ${id} for bulk review`).check();
  const requests: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST") requests.push(new URL(request.url()).pathname);
  });
  await page.getByTestId("bulk-reject").click();
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("reject: 2 of 2 items")).toBeVisible();
  expect(requests).toEqual(["/admin/quarantine/bulk/reject"]);
  expect(await mockActions(page)).toEqual(ids.map((id) => ({ action: "reject", quarantine_id: id, bulk: true })));
  await expect(page.getByTestId("bulk-bar")).toHaveCount(0);
});

test("select group takes the 50 oldest items of a larger group and says so", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await connect(page);
  await page.getByTestId("select-group").first().check();
  await expect(page.getByTestId("bulk-bar")).toContainText("50 selected");
  await expect(page.getByTestId("bulk-group-note")).toHaveText(/^Selected the 50 oldest of \d+ in this group\. The other \d+ stay in the list\.$/);
  await expect(page.getByTestId("bulk-reject")).toBeEnabled();
  await expect(page.getByTestId("bulk-postpone")).toBeEnabled();
  await page.getByTestId("bulk-postpone").click();
  await expect(page.getByTestId("bulk-list").getByRole("listitem")).toHaveCount(50);
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("postpone: 50 of 50 items")).toBeVisible();
  expect(await mockActions(page)).toHaveLength(50);
});

test("a bulk result lists each failed item and selects them again", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  const failed = "q_seed_0000000000000001";
  await page.route("**/admin/quarantine/bulk/postpone", async (route) => {
    // The router does not receive the failed item, so it stays held.
    const sent = route.request().postDataJSON() as { items: Array<{ quarantine_id: string }> };
    const response = await route.fetch({ postData: { ...sent, items: sent.items.filter((item) => item.quarantine_id !== failed) } });
    const body = await response.json() as { results: Array<Record<string, unknown>>; succeeded: number; failed: number };
    const failure = { quarantine_id: failed, ok: false, status: 409, error: "quarantine_review_changed", message: "changed" };
    await route.fulfill({ response, json: { ...body, results: [...body.results, failure], failed: body.failed + 1 } });
  });
  await connect(page);
  for (const id of ["q_seed_0000000000000000", failed]) await page.getByLabel(`select ${id} for bulk review`).check();
  await page.getByTestId("bulk-postpone").click();
  await page.getByTestId("bulk-confirm").click();
  const result = page.getByTestId("bulk-result");
  await expect(result).toContainText("postpone: 1 of 2 items");
  await expect(result.getByRole("listitem")).toHaveCount(1);
  await expect(result.getByRole("listitem")).toContainText("This item changed since you opened it");
  await page.getByTestId("bulk-select-again").click();
  await expect(result).toHaveCount(0);
  await expect(page.getByTestId("bulk-bar")).toContainText("1 selected");
  await expect(page.getByLabel(`select ${failed} for bulk review`)).toBeChecked();
});

test("a scan with the current rules shows the result and releases nothing", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-conversation`);
  await connect(page);
  await openItem(page, CONVERSATION_ID);
  const drawer = page.getByTestId("item-detail");
  await expect(drawer.getByTestId("reevaluate")).toHaveCount(0);
  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();
  await drawer.getByTestId("reevaluate").click();
  await expect(drawer.getByTestId("reevaluation-result")).toContainText(
    "This item passes the current rules. It stays held until you approve it.",
  );
  await expect(drawer.getByTestId("reevaluation-findings")).toHaveCount(0);
  // The item stays open, decrypted, and in the list.
  await expect(drawer.getByTestId("transcript")).toBeVisible();
  await expect(page.getByTestId("approve-open")).toBeEnabled();
  expect(await mockActions(page)).toEqual([{ action: "reevaluate", quarantine_id: CONVERSATION_ID }]);

  await openItem(page, RETAIN_ID);
  await page.getByTestId("decrypt").click();
  await drawer.getByTestId("reevaluate").click();
  await expect(drawer.getByTestId("reevaluation-result")).toContainText("The current rules still hold this item.");
  await expect(drawer.getByTestId("reevaluation-findings")).toContainText("Looks like a secret or a credential");

  // The stored result shows again before decryption.
  await openItem(page, CONVERSATION_ID);
  await expect(drawer.getByTestId("reevaluation-result")).toContainText("This item passes the current rules.");
  await backToList(page);
  await expect(page.getByTestId(`row-${RETAIN_ID}`)).toBeVisible();
  await expect(page.getByTestId(`row-${CONVERSATION_ID}`).getByTestId("flag-passes")).toBeVisible();
});

test("bulk approve decrypts the selection, shows the list, and sends one request", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-conversation`);
  await connect(page);
  await page.getByLabel(`select ${CONVERSATION_ID} for bulk review`).check();
  await expect(page.getByTestId("bulk-approve")).toBeDisabled();
  await expect(page.getByTestId("bulk-hint")).toContainText("import the decryption key in an item or give the review agent credential");

  await openItem(page, CONVERSATION_ID);
  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();
  await page.getByTestId("reevaluate").click();
  await expect(page.getByTestId("reevaluation-result")).toBeVisible();

  await backToList(page);
  await page.getByTestId("bulk-approve").click();
  const list = page.getByTestId("bulk-approve-list").getByRole("listitem");
  await expect(list).toHaveText([/^Session · 10 messages · .*passes the current rules$/]);
  expect((await mockActions(page)).map((a) => a["action"])).toEqual(["reevaluate"]);
  await expect(page.getByRole("dialog", { name: "Approve into memory 1 item?" })).toBeVisible();
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("approve into memory: 1 of 1 items")).toBeVisible();
  expect((await mockActions(page)).at(-1)).toEqual({ action: "approve", quarantine_id: CONVERSATION_ID, bulk: true });
  await expect(page.getByTestId(`row-${CONVERSATION_ID}`)).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("the console warns before a pending limit or an expiry causes a loss", async ({ page }) => {
  await connect(page);
  await expect(page.getByTestId("queue-warnings")).toHaveCount(0);
  await page.request.post(`${MOCK_ORIGIN}/__seed-warnings`);
  await page.getByTestId("refresh").click();
  const warnings = page.getByTestId("queue-warnings");
  await expect(warnings).toContainText(
    "claude-code is near the limit: 46 of 50 pending. At 50, the router rejects new writes that need a review.",
  );
  await expect(warnings).toContainText("2 items expire within 7 days. The router deletes an expired item without a review.");
  await expect(page.getByTestId("tab-write").getByTestId("warn-dot")).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("review token can be added when an action needs it", async ({ page }) => {
  await page.goto("/");
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN").fill(READ);
  await page.getByRole("button", { name: "Connect" }).click();
  await openItem(page, RECALL_ID);
  await expect(page.getByTestId("postpone")).toBeDisabled();
  await expect(page.getByTestId("action-hint")).toContainText("review token");
  const prompt = page.getByTestId("token-prompt-review");
  await prompt.getByPlaceholder("MEMORY_ROUTER_ADMIN_REVIEW_TOKEN").fill(REVIEW);
  await prompt.getByRole("button", { name: "Use review token" }).click();
  await expect(page.getByTestId("token-prompt-review")).toHaveCount(0);
  await page.getByTestId("postpone").click();
  await expect(page.getByText(`postponed ${RECALL_ID}`)).toBeVisible();
});
