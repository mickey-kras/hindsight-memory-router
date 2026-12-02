import { expect, test, type Page } from "@playwright/test";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// WebAuthn needs a secure context and a host name as RP ID, so these tests use
// http://localhost instead of the 127.0.0.1 base URL.
const UI = `http://localhost:${process.env.UI_PORT ?? "4173"}`;
const MOCK_ORIGIN = `http://127.0.0.1:${process.env.MOCK_PORT ?? "8899"}`;
const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures");
const PRIVATE_PEM = readFileSync(path.join(FIXTURES, "quarantine-private.pem"), "utf8");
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
async function hardwareMode(page: Page, options: { mode?: boolean; postpone?: boolean } = {}) {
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
      transport: "internal",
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
  await expect(page.getByTestId("stats")).toBeVisible();
}

async function openItem(page: Page, phone: boolean, id: string) {
  await page.getByTestId(`tab-${id === RECALL_ID ? "read" : "write"}`).click();
  await page.getByTestId(`${phone ? "card" : "row"}-${id}`).click();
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

  await openItem(page, phone, RECALL_ID);
  await page.getByTestId("reject-open").click();
  await page.getByTestId("confirm-action").click();
  await expect(page.getByText(`rejected ${RECALL_ID}`)).toBeVisible();

  await openItem(page, phone, RETAIN_ID);
  await page.getByTestId("key-input").fill(PRIVATE_PEM);
  await page.getByTestId("import-key").click();
  await page.getByTestId("decrypt").click();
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

test("postpone asks for a touch only when the router requires it", async ({ page }, testInfo) => {
  await hardwareMode(page, { postpone: true });
  await signIn(page);
  await openItem(page, testInfo.project.name === "phone", RECALL_ID);
  await page.getByTestId("postpone").click();
  await expect(page.getByText(`postponed ${RECALL_ID}`)).toBeVisible();
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["postpone"]);
});

test("bulk actions confirm every item in turn", async ({ page }, testInfo) => {
  test.skip(testInfo.project.name === "phone", "bulk selection lives in the desktop table");
  await page.request.post(`${MOCK_ORIGIN}/__seed-more`);
  await hardwareMode(page);
  await signIn(page);
  const ids = ["q_seed_0000000000000000", "q_seed_0000000000000001"];
  for (const id of ids) await page.getByLabel(`select ${id} for bulk review`).check();
  await expect(page.getByTestId("bulk-bar")).toContainText("own security key touch");
  await page.getByTestId("bulk-reject").click();
  await page.getByTestId("bulk-confirm").click();
  await expect(page.getByText(/: 2 of 2 items/)).toBeVisible();
  expect((await confirmations(page)).map(({ action, quarantine_id }) => [action, quarantine_id])).toEqual(
    ids.map((id) => ["reject", id]),
  );
});

test("a cleanup execution needs a touch bound to the preview", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.getByRole("button", { name: "Cleanup", exact: true }).click();
  await page.getByTestId("cleanup-preview-run").click();
  await expect(page.getByTestId("cleanup-preview")).toContainText("3 items");
  expect(await confirmations(page)).toEqual([]);
  await page.getByTestId("cleanup-execute").click();
  await expect(page.getByText(/cleanup removed 3 items/)).toBeVisible();
  expect((await confirmations(page)).map(({ action }) => action)).toEqual(["cleanup"]);
});

test("an ended session returns to the security key sign-in", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.request.post(`${MOCK_ORIGIN}/__hardware/expire`);
  await page.getByTestId("refresh").click();
  await expect(page.getByTestId("hardware-login")).toContainText("session ended");
  expect(await page.evaluate(() => sessionStorage.getItem("mr-console-session"))).toBeNull();
  await page.getByTestId("hardware-sign-in").click();
  await expect(page.getByTestId("stats")).toBeVisible();
});

test("enrolls and removes a key with a confirmation and keeps two", async ({ page }) => {
  await hardwareMode(page);
  await signIn(page);
  await page.getByTestId("security-keys-toggle").click();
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
