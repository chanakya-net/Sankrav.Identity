import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium, expect } from "@playwright/test";

const endpoint = readFileSync(0, "utf8").trim();
assert.match(endpoint, /^https:\/\/127\.0\.0\.1:\d+$/);
const origin = "https://accounts.sankrav.test";
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH,
  args: [
    `--host-resolver-rules=MAP accounts.sankrav.test:443 ${new URL(endpoint).host}`,
  ],
});
try {
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(8000);
  await page.goto(origin + "/Account/SignIn");
  await page.locator("#signin-identifier").fill("browser@sankrav.test");
  await page.locator("#signin-password").fill("synthetic oidc phrase");
  await page.locator("#signin-password").press("Enter");
  await expect(page.locator("#signin-password")).toHaveCount(0);
  await page.route("https://other.test/", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<a href="${origin}/connect/logout">Continue</a>
        <form method="post" action="${origin}/connect/logout">
          <input name="client_id" value="retail-web-local"><button>Submit</button>
        </form>`,
    }),
  );
  await page.goto("https://other.test/");
  await Promise.all([
    page.waitForNavigation(),
    page.getByRole("button", { name: "Submit" }).click(),
  ]);
  await page.goto(origin + "/Account");
  await expect(page.locator(".home-grid")).toBeVisible();
  for (const confirm of [false, true]) {
    await page.goto("https://other.test/");
    await page.getByRole("link").click();
    const form = page.locator("form:has(input[name=ticket])");
    await expect(form).toBeVisible();
    if (confirm) {
      await form.locator("button").press("Enter");
      await expect(page.locator("#signin-password")).toBeVisible();
    } else {
      await form.locator("a").press("Enter");
      await expect(page.locator(".home-grid")).toBeVisible();
    }
  }
} finally {
  await browser.close();
}
