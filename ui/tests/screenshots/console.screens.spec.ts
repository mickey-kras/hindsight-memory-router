import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "../..");
const OUT = path.join(ROOT, "screenshots");
const PRIVATE_PEM = readFileSync(path.join(ROOT, "tests/fixtures/quarantine-private.pem"), "utf8");
const CONVERSATION_ID = "q_retain_c0ffee0123456789";
const MOCK_ORIGIN = `http://127.0.0.1:${process.env.MOCK_PORT ?? "8899"}`;
const THEMES = ["dark", "light"] as const;

async function connect(page: Page, theme: (typeof THEMES)[number]) {
  await page.addInitScript((value) => localStorage.setItem("mr-theme", value), theme);
  await page.goto("/");
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_READ_TOKEN").fill("e2e-read-token");
  await page.getByTestId("optional-tokens").locator("summary").click();
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_REVIEW_TOKEN").fill("e2e-review-token");
  await page.getByPlaceholder("MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN").fill("e2e-cleanup-token");
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByTestId("tab-write")).not.toContainText("…");
}

async function shot(page: Page, name: string) {
  await page.mouse.move(0, 0);
  await page.screenshot({ path: path.join(OUT, `${name}.png`) });
}

for (const theme of THEMES) {
  test(`console screens, ${theme}`, async ({ page }, testInfo) => {
    const prefix = `${testInfo.project.name}-${theme}`;
    const phone = testInfo.project.name === "phone";
    await page.request.post(`${MOCK_ORIGIN}/__reset`);
    for (const seed of ["__seed-conversation", "__seed-blocked", "__seed-warnings"]) {
      await page.request.post(`${MOCK_ORIGIN}/${seed}`);
    }
    await connect(page, theme);
    await shot(page, `${prefix}-1-list`);

    await page.getByTestId(`row-${CONVERSATION_ID}`).getByRole("button").click();
    await page.getByTestId("key-input").fill(PRIVATE_PEM);
    await page.getByTestId("import-key").click();
    await page.getByTestId("decrypt").click();
    await expect(page.getByTestId("transcript")).toBeVisible();
    await shot(page, `${prefix}-2-item`);

    if (phone) {
      await page.getByLabel("close detail").click();
      await page.getByTestId("tab-more").click();
    }
    await page.getByTestId("nav-cleanup").click();
    await page.getByTestId("cleanup-preview-run").click();
    await expect(page.getByTestId("cleanup-preview")).toBeVisible();
    await shot(page, `${prefix}-3-cleanup`);
  });
}
