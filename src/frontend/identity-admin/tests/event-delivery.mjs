// Starts only through the explicit disposable integration harness. The parent
// supplies the loopback test site and synthetic credentials over private pipes.
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';
import { chromium, expect } from '@playwright/test';

const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const origin = (await lines.next()).value;
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
const errors = [];
page.on('pageerror', (error) => errors.push(error.name));
page.setDefaultTimeout(12000);
const field = page.getByLabel(/Check every/);
const area = page.locator('identity-event-delivery');

async function authenticate(login) {
  process.stdout.write('factor\n');
  const account = JSON.parse((await lines.next()).value);
  if (login) await page.getByLabel('Operator ID').fill(account.Name);
  await page.getByLabel('Password', { exact: true }).fill(account.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(account.Code);
  await page.getByRole('button', { name: login ? 'Sign in' : 'Confirm change', exact: true }).click();
}

async function openForm() {
  const opener = area.getByRole('button', { name: 'Change', exact: true });
  if (await field.isVisible()) return;
  await opener.click();
  await field.waitFor();
}

async function change(minutes, width, colorScheme) {
  await page.setViewportSize({ width, height: 900 });
  await page.emulateMedia({ colorScheme });
  await openForm();
  if (minutes === 10) await area.getByRole('button', { name: 'Restore default' }).click();
  else await field.fill(String(minutes));
  await expect(field).toHaveValue(String(minutes));
  await area.getByLabel('Reason for change').fill('Adjust recovery interval');
  await area.getByRole('button', { name: 'Review change', exact: true }).press('Enter');
  await area.getByText(new RegExp('→ ' + minutes + ' minutes')).waitFor();
  await expect(area.getByLabel('Password', { exact: true })).toBeFocused();
  await area.getByRole('button', { name: 'Back', exact: true }).press('Enter');
  await expect(field).toBeFocused();
  await area.getByRole('button', { name: 'Review change', exact: true }).click();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  const saved = page.waitForResponse(
    (r) => r.url().endsWith('/settings/event-delivery') && r.request().method() === 'PUT',
  );
  await authenticate(false);
  const response = await saved;
  assert.equal(response.status(), 200);
  await area.getByText(/Saved\./).waitFor();
  await area.getByText(/Applied\.\s*2 of 2 workers confirmed/).waitFor();
  await expect(area.locator('.figure')).toHaveText(minutes + ' minutes');
  await expect(field).toBeHidden();
  await expect(area.getByRole('button', { name: 'Change', exact: true })).toBeFocused();
}

try {
  await page.goto(origin);
  await authenticate(true);
  await page.locator('nav a[href="#/settings"]').click();
  await openForm();
  await expect(field).toHaveValue('10');
  for (const invalid of ['', '0', '1.1', '-1', 'abc', '2147483648']) {
    await field.fill(invalid);
    await area.getByRole('alert').waitFor();
    assert(await area.getByRole('button', { name: 'Review change', exact: true }).isDisabled());
  }
  await change(15, 1440, 'light');
  await change(22, 360, 'dark');
  await change(10, 720, 'light');
  assert.deepEqual(errors, []);
} finally {
  input.close();
  await browser.close();
}
