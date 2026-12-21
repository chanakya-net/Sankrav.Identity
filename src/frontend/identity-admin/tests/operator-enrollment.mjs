// Only run in the isolated test container with synthetic factors over private pipes.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const origin = (await lines.next()).value;
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
async function credentials(name) {
  process.stdout.write(name + '\n');
  return JSON.parse((await lines.next()).value);
}
async function issue(name) {
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(6500);
  await page.goto(origin + '/#/operators');
  const login = await credentials(name);
  await page.getByLabel('Operator ID', { exact: true }).fill(name);
  await page.getByLabel('Password', { exact: true }).fill(login.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(login.Code);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const card = page.locator('identity-operator-handoff');
  await card.getByRole('button', { name: 'Issue setup code' }).click();
  await card.getByLabel('Verification record reference').fill('verified-test');
  await card.getByRole('checkbox').check();
  const step = await credentials(name);
  await card.getByLabel('Password', { exact: true }).fill(step.Password);
  await card.getByLabel('Authenticator code', { exact: true }).fill(step.Code);
  await card.getByRole('button', { name: 'Issue setup code' }).click();
  const code = await card.locator('code').innerText();
  await page.close();
  return code;
}
try {
  const first = await issue('operator');
  const second = await issue('reviewer');
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 320, height: 800 } });
  page.setDefaultTimeout(6500);
  await page.goto(origin + '/');
  await page.getByRole('link', { name: 'Set up or recover an operator account' }).click();
  await page.locator('identity-operator-setup').getByLabel('Operator ID', { exact: true }).fill('recipient');
  await page.getByLabel('Requester setup code').fill(first);
  await page.getByLabel('Reviewer setup code').fill(second);
  await page.getByRole('button', { name: 'Set up authenticator' }).click();
  const key = await page.locator('identity-operator-setup code').innerText();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByLabel(/^New password/).fill('synthetic password value');
  await page.getByLabel('Repeat new password').fill('synthetic password value');
  process.stdout.write(key + '\n');
  await page.getByLabel('Authenticator code', { exact: true }).fill((await lines.next()).value);
  await page.getByRole('button', { name: 'Activate operator access' }).click();
  await expect(page.getByText(/Access activated/)).toBeVisible();
  await expect(page.locator('identity-operator-setup code')).toHaveCount(0);
} finally {
  input.close();
  await browser.close();
}
