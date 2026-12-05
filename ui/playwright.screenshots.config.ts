import { defineConfig } from "@playwright/test";
import base from "./playwright.config";

// npm run screenshots: the console with fixture data, laptop and phone, dark and light, into screenshots/.
export default defineConfig({
  ...base,
  testDir: "tests/screenshots",
  outputDir: "test-results/screenshots",
});
