import { expect, test, type Page } from "@playwright/test";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// WebAuthn needs a secure context and a host name as RP ID, so these tests use
// http://localhost instead of the 127.0.0.1 base URL.
const UI = `http://localhost:${process.env.UI_PORT ?? "4173"}`;
const MOCK_ORIGIN = `http://127.0.0.1:${process.env.MOCK_PORT ?? "8899"}`;
const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures");
const AGENT_CREDENTIAL = "a".repeat(32);
const RETAIN_ID = "q_retain_0123456789abcdef";
const RECALL_ID = "q_recall_aaaabbbbccccdddd";

interface SeededKey {
  readonly id: Buffer;
  readonly privateKey: string;
  readonly publicKey: string;
}

interface Confirmation {
  readonly action: string;
  readonly quarantine_id: string | null;
  readonly credential: string;
}

function seededKey(): SeededKey {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    id: randomBytes(32),
    privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
    publicKey: publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
  };
}

// Configures the mock router and gives Chromium a virtual FIDO2 authenticator
// (CTAP2, PIN verified, touch simulated) that holds the seeded keys.
async function hardwareMode(page: Page, options: { mode?: boolean; postpone?: boolean; prf?: boolean } = {}) {
  const keys = [seededKey(), seededKey()];
  const configured = await page.request.post(`${MOCK_ORIGIN}/__hardware`, {
    data: {
      mode: options.mode ?? true,
      postpone_step_up: options.postpone ?? false,
      credentials: keys.map((key, index) => ({ id: key.id.toString("base64url"), publicKey: key.publicKey, label: `key-${index}` })),
    },
  });
  expect(configured.ok()).toBe(true);
  const client = await page.context().newCDPSession(page);
  await client.send("WebAuthn.enable");
  const { authenticatorId } = await client.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      // A PRF credential is made on a roaming security key.
      transport: options.prf ? "usb" : "internal",
      ...(options.prf ? { hasPrf: true } : {}),
      hasResidentKey: false,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  for (const key of keys) {
    await client.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: {
        credentialId: key.id.toString("base64"),
        isResidentCredential: false,
        rpId: "localhost",
        privateKey: key.privateKey,
        signCount: 0,
      },
    });
  }
  return keys;
}

async function confirmations(page: Page): Promise<Confirmation[]> {
  const response = await page.request.get(`${MOCK_ORIGIN}/__hardware`);
  return ((await response.json()) as { confirmations: Confirmation[] }).confirmations;
}

async function signIn(page: Page) {
  await page.goto(UI);
  await expect(page.getByTestId("hardware-login")).toBeVisible();
  await expect(page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN")).toHaveCount(0);
  await page.getByTestId("hardware-sign-in").click();
  // The counts show once the first list request completes.
  await expect(page.getByTestId("tab-write")).not.toContainText("…");
}

// On a phone an open item is a full page without the tab bar: go back to the list first.
async function backToList(page: Page) {
  const close = page.getByLabel("close detail");
  if (await close.isVisible()) await close.click();
}

async function openItem(page: Page, id: string) {
  await backToList(page);
  await page.getByTestId("nav-review").click();
  await page.getByTestId(`tab-${id === RECALL_ID ? "read" : "write"}`).click();
  // A row holds a bulk checkbox and one button that opens the item.
  await page.getByTestId(`row-${id}`).getByRole("button").click();
}

// Security keys are a part of the Access page, which is under More on a phone.
async function openKeys(page: Page, phone: boolean) {
  if (phone) await page.getByTestId("tab-more").click();
  await page.getByTestId("nav-access").click();
  await page.getByTestId("access-open-keys").click();
}

// Hardware-key mode shows no pasted key: the local review agent decrypts the open item.
async function decryptWithAgent(page: Page, id: string) {
  const decrypted: unknown = JSON.parse(readFileSync(path.join(FIXTURES, `${id}.decrypted.json`), "utf8"));
  await page.route("http://127.0.0.1:8765/decrypt", async (route) => {
    await route.fulfill({ json: { decrypted }, headers: { "Access-Control-Allow-Origin": "*" } });
  });
  await expect(page.getByTestId("agent-credential")).toBeVisible();
  await expect(page.getByTestId("key-input")).toHaveCount(0);
  await expect(page.getByTestId("import-key")).toHaveCount(0);
  await expect(page.getByTestId("use-agent")).toHaveCount(0);
  await page.getByTestId("agent-credential").fill(AGENT_CREDENTIAL);
  await page.getByTestId("decrypt-agent").click();
}

test.beforeEach(async ({ page }) => {
  expect((await page.request.post(`${MOCK_ORIGIN}/__reset`)).ok()).toBe(true);
});

test("signs in with a security key and confirms each review action", async ({ page }, testInfo) => {
  await hardwareMode(page);
  const authorization: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/admin/")) authorization.push(request.headers()["authorization"] ?? "");
  });
  await signIn(page);
  const phone = testInfo.project.name === "phone";

  await openItem(page, RECALL_ID);
  await page.getByTestId("reject-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`rejected ${RECALL_ID}`)).toBeVisible();

  await openItem(page, RETAIN_ID);
  await decryptWithAgent(page, RETAIN_ID);
  await expect(page.getByTestId("decrypted-with")).toBeVisible();
  await page.getByTestId("approve-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`approved ${RETAIN_ID}`)).toBeVisible();

  expect((await confirmations(page)).map(({ action, quarantine_id }) => [action, quarantine_id])).toEqual([
    ["reject", RECALL_ID],
    ["approve", RETAIN_ID],
  ]);
  expect(authorization.length).toBeGreaterThan(3);
  expect(authorization.every((value) => /^Bearer mrhk_/.test(value))).toBe(true);
  const stored = await page.evaluate(() => Object.keys(sessionStorage));
  expect(stored).toEqual(["mr-console-session"]);
});

test("a masked approval shows the masked text and the touch confirms it", async ({ page }, testInfo) => {
  await hardwareMode(page);
  await signIn(page);
  await openItem(page, RETAIN_ID);
  await expect(page.getByTestId("mask-open")).toHaveCount(0);
  await decryptWithAgent(page, RETAIN_ID);
  await page.getByTestId("mask-open").click();
  await expect(page.getByTestId("mask-counts")).toHaveText("1 × key or token");
  await expect(page.getByTestId("mask-list")).toContainText("wifi password is [masked: key or token]");
  await expect(page.getByTestId("mask-dialog")).not.toContainText("correct-horse");
  // The preview needs no touch.
  expect(await confirmations(page)).toHaveLength(0);
  await page.screenshot({ path: testInfo.outputPath("mask-preview.png") });
  await page.getByTestId("mask-confirm").click();
  await expect(page.getByText(`approved ${RETAIN_ID} with 1 masked`)).toBeVisible();
  const [confirmed] = await confirmations(page);
  expect(confirmed).toMatchObject({ action: "approve_masked", quarantine_id: RETAIN_ID });
  expect(confirmed.detail).toEqual({ masked_sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
});

test("postpone asks for a touch only when the router requires it", async ({ page }, testInfo) => {
  await hardwareMode(page, { postpone: true });
  await signIn(page);
  await openItem(page, RECALL_ID);
  await page.getByTestId("postpone").click();
  await expect(page.getByText(`postponed ${RECALL_ID}`)).toBeVisible();
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["postpone"]);
});

test("one touch confirms a bulk reject and a bulk approve; a scan needs none", async ({ page }) => {
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await hardwareMode(page);
  await signIn(page);
  const ids = ["q_seed_0000000000000000", "q_seed_0000000000000001"];
  for (const id of ids) await page.getByLabel(`select ${id} for bulk review`).check();
  await expect(page.getByTestId("bulk-hint")).toContainText("One security key touch confirms the full set.");
  await page.getByTestId("bulk-reject").click();
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("reject: 2 of 2 items")).toBeVisible();
  expect(await confirmations(page)).toMatchObject([{ action: "bulk_reject", quarantine_id: null, detail: { count: 2 } }]);

  await openItem(page, RETAIN_ID);
  await decryptWithAgent(page, RETAIN_ID);
  await page.getByTestId("reevaluate").click();
  await expect(page.getByTestId("reevaluation-result")).toContainText("The current rules still hold this item.");
  expect(await confirmations(page)).toHaveLength(1);

  await backToList(page);
  await page.getByLabel(`select ${RETAIN_ID} for bulk review`).check();
  await expect(page.getByTestId("bulk-hint")).not.toContainText("import the decryption key");
  await page.getByTestId("bulk-agent-credential").fill(AGENT_CREDENTIAL);
  await page.getByTestId("bulk-approve").click();
  await expect(page.getByTestId("bulk-approve-list").getByRole("listitem")).toHaveText([/still held by the current rules$/]);
  expect(await confirmations(page)).toHaveLength(1);
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText("approve into memory: 1 of 1 items")).toBeVisible();
  expect((await confirmations(page)).map(({ action, quarantine_id }) => [action, quarantine_id])).toEqual([
    ["bulk_reject", null],
    ["bulk_approve", null],
  ]);
});

test("a cleanup execution needs a touch bound to the preview", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.getByTestId("nav-cleanup").click();
  await page.getByTestId("cleanup-all").check();
  await expect(page.getByTestId("cleanup-preview")).toContainText("3 items");
  expect(await confirmations(page)).toEqual([]);
  await page.getByTestId("cleanup-execute").click();
  expect(await confirmations(page)).toEqual([]);
  await page.getByTestId("cleanup-confirm").click();
  await expect(page.getByText(/^3 items deleted/)).toBeVisible();
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["cleanup"]);
});

test("an intake approval needs a touch bound to the document and its file digest", async ({ page }) => {
  // The pending document that tests/e2e/mockIntake.mjs seeds.
  const fileSha = createHash("sha256").update("field guide").digest("hex");
  const documentId = `upload:books:${fileSha}`;
  await hardwareMode(page);
  await signIn(page);
  await page.getByTestId("nav-intake").click();
  await page.getByTestId(`intake-row-${documentId}`).getByRole("button").click();
  await page.getByTestId("intake-approve").click();
  const options = page.waitForRequest((request) => request.url().endsWith("/auth/console/step-up/options"));
  const action = page.waitForRequest((request) => request.url().endsWith(`${encodeURIComponent(documentId)}/approve`));
  await page.getByTestId("intake-confirm-action").click();
  expect((await options).postDataJSON()).toEqual({ action: "intake_approve", document_id: documentId, expected_sha256: fileSha });
  const sent = (await action).postDataJSON() as { expected_sha256: string; step_up: { challenge_id: string } };
  expect(sent.expected_sha256).toBe(fileSha);
  expect(typeof sent.step_up.challenge_id).toBe("string");
  await expect(page.getByTestId("intake")).toContainText("Approved Field guide");
  expect(await confirmations(page)).toMatchObject([
    { action: "intake_approve", quarantine_id: null, sha256: fileSha, detail: { document_id: documentId } },
  ]);
});

test("one touch removes a set of documents", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.getByTestId("nav-intake").click();
  await page.getByTestId("intake-tab-all").click();
  await page.getByTestId("intake-select-all").click();
  await page.getByTestId("intake-bulk-remove").click();
  await expect(page.getByTestId("intake-confirm")).toContainText("One security key touch confirms all 4.");
  await page.getByTestId("intake-confirm-action").click();
  await expect(page.getByTestId("intake")).toContainText("Removed 4 documents.");
  await expect(page.getByTestId("intake-list")).toHaveText("Nothing here.");
  expect(await confirmations(page)).toMatchObject([{ action: "intake_bulk_remove", quarantine_id: null, detail: { count: 4 } }]);
});

test("a restored session keeps key import hidden before the mode request completes", async ({ page }, testInfo) => {
  await hardwareMode(page);
  await signIn(page);
  let release = (): void => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/auth/console/mode", async (route) => {
    await held;
    await route.continue();
  });
  await page.reload();
  await expect(page.getByTestId("stats")).toBeVisible();
  await openItem(page, RETAIN_ID);
  await expect(page.getByTestId("agent-credential")).toBeVisible();
  await expect(page.getByTestId("key-input")).toHaveCount(0);
  await expect(page.getByTestId("import-key")).toHaveCount(0);
  release();
});

test("an ended session asks for the security key again and keeps the page", async ({ page }, testInfo) => {
  await hardwareMode(page);
  await signIn(page);
  const phone = testInfo.project.name === "phone";
  // The countdown is in the sidebar, or under More on a phone (and on each page when little time is left).
  if (phone) await page.getByTestId("tab-more").click();
  await expect(page.getByTestId("session-countdown")).toHaveText(/Session ends in 1[34]:\d\d/);
  await openItem(page, RETAIN_ID);
  await decryptWithAgent(page, RETAIN_ID);
  await expect(page.getByTestId("content-text")).toHaveText(/correct-horse-battery-staple/);

  await page.request.post(`${MOCK_ORIGIN}/__hardware/expire`);
  await page.getByTestId("approve-open").click();
  await page.getByTestId("confirm-action").click();
  const ended = page.getByTestId("session-ended");
  await expect(ended).toContainText("The console session ended.");
  expect(await page.evaluate(() => sessionStorage.getItem("mr-console-session"))).toBeNull();
  // The sign-in screen does not replace the page: the open item and its decrypted view stay.
  await expect(page.getByTestId("hardware-login")).toHaveCount(0);
  await expect(page.getByTestId("item-detail")).toBeVisible();
  await expect(page.getByTestId("content-text")).toHaveText(/correct-horse-battery-staple/);
  expect(await confirmations(page)).toEqual([]);

  await page.getByTestId("session-sign-in").click();
  await expect(ended).toHaveCount(0);
  if (!phone) await expect(page.getByTestId("session-countdown")).toBeVisible();
  // No new decryption after the sign-in.
  await expect(page.getByTestId("agent-credential")).toHaveCount(0);
  await expect(page.getByTestId("content-text")).toHaveText(/correct-horse-battery-staple/);
  await page.getByTestId("approve-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`approved ${RETAIN_ID}`)).toBeVisible();
  expect((await confirmations(page)).map(({ action, quarantine_id }) => [action, quarantine_id])).toEqual([
    ["approve", RETAIN_ID],
  ]);
});

test("an ended session found by a refresh keeps the list and signs in again in place", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.request.post(`${MOCK_ORIGIN}/__hardware/expire`);
  await page.getByTestId("refresh").click();
  await expect(page.getByTestId("session-ended")).toBeVisible();
  await expect(page.getByTestId(`row-${RETAIN_ID}`)).toBeVisible();
  await page.getByTestId("session-sign-in").click();
  await expect(page.getByTestId("session-ended")).toHaveCount(0);
  await page.getByTestId("refresh").click();
  await expect(page.getByTestId(`row-${RETAIN_ID}`)).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("enrolls and removes a key with a confirmation and keeps two", async ({ page }, testInfo) => {
  await hardwareMode(page);
  await signIn(page);
  await openKeys(page, testInfo.project.name === "phone");
  const panel = page.getByTestId("security-keys");
  await expect(panel.getByRole("button", { name: "Remove" })).toHaveCount(2);
  for (const button of await panel.getByRole("button", { name: "Remove" }).all()) await expect(button).toBeDisabled();

  await page.getByTestId("key-label").fill("desk");
  await page.getByTestId("enroll-key").click();
  await expect(panel.getByText("enrolled desk")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Remove" })).toHaveCount(3);
  await panel.locator("li", { hasText: "desk" }).getByRole("button", { name: "Remove" }).click();
  await expect(panel.getByText("removed desk")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Remove" })).toHaveCount(2);
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["enroll_key", "remove_key"]);
});

test("with the mode off the console keeps the token form", async ({ page }) => {
  await hardwareMode(page, { mode: false });
  await page.goto(UI);
  await expect(page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN")).toBeVisible();
  await expect(page.getByTestId("hardware-login")).toHaveCount(0);
});

test("a security key decrypts an item quarantined after decryption was enabled", async ({ page }, testInfo) => {
  const phone = testInfo.project.name === "phone";
  const [key] = await hardwareMode(page, { prf: true });
  const reference = createHash("sha256").update(key.id).digest("hex");
  await signIn(page);

  await openKeys(page, phone);
  await expect(page.getByTestId("decrypt-keys-note")).toContainText("only the items quarantined after");
  await page.getByTestId(`enable-decrypt-${reference}`).click();
  await expect(page.getByTestId(`decrypts-${reference}`)).toBeVisible();
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["enable_decrypt"]);

  // The mock encrypted this item again for the new recipient, as the router does for new items.
  await openItem(page, RETAIN_ID);
  await expect(page.getByTestId("security-key-hint")).toHaveCount(0);
  // The review agent stays available if the key gives no PRF output.
  await expect(page.getByTestId("agent-credential")).toBeVisible();
  await page.getByTestId("decrypt-security-key").click();
  await expect(page.getByTestId("decrypted-with")).toContainText("security key");
  await expect(page.getByTestId("item-detail")).toContainText("correct-horse-battery-staple");

  // An item from before has no wrapped key for the security key.
  await openItem(page, RECALL_ID);
  await expect(page.getByTestId("security-key-hint")).toHaveText(
    "Quarantined before security-key decryption was enabled. Use the review agent.",
  );
  await expect(page.getByTestId("decrypt-security-key")).toHaveCount(0);
  await expect(page.getByTestId("agent-credential")).toBeVisible();
});
