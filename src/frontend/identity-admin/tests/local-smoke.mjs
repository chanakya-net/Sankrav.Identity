// Read-only browser journey against the isolated local operator deployment. No screenshots or credentials in test output.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { chromium } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../../', import.meta.url));
const [user, password] = readFileSync(root + '.local-certs/preview/admin/login.txt', 'utf8').split('\n');
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
try {
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  const issues = [];
  page.on('pageerror', (error) => issues.push(error.name));
  page.on('console', (entry) => {
    if (entry.type() === 'error' && entry.text().includes('Content Security Policy')) issues.push('CSP violation');
  });
  page.setDefaultTimeout(10000);
  await page.goto('https://localhost:8543/');
  await page.getByLabel('Operator ID').fill(user);
  await page.getByLabel('Password').fill(password);
  const code = execFileSync('python3', [root + 'scripts/dev/operator-code.py'], { encoding: 'utf8' }).slice(0, 6);
  await page.getByLabel('Authenticator code').fill(code);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.locator('nav').waitFor();
  await page.getByRole('searchbox').fill('Alice Synthetic');
  await page.locator('button.row').first().waitFor();
  await page.getByText('Review disable', { exact: true }).click();
  await page.getByLabel('Password', { exact: true }).waitFor({ state: 'visible' });
  await page.getByLabel('Authenticator code', { exact: true }).waitFor({ state: 'visible' });
  await page.getByText('Cancel', { exact: true }).click();
  await page.locator('#details summary').click();
  assert.equal(await page.getByText('Review permanent closure').count(), 0);
  for (const area of ['applications', 'settings', 'keys', 'events', 'audit']) {
    const loaded = page.waitForResponse((response) => response.url().endsWith('/admin/v1/' + area));
    await page
      .locator('a[href="#/' + area + '"]')
      .first()
      .click();
    assert.equal((await loaded).status(), 200);
    if (area === 'settings') await page.locator('.setting').first().waitFor();
    else await page.locator('.other summary').first().click();
  }
  for (const area of ['operators', 'roles']) {
    const loaded = page.waitForResponse((response) => response.url().endsWith('/admin/v1/' + area));
    await page.locator('nav a[href="#/' + area + '"]').click();
    assert.equal((await loaded).status(), 200);
  }
  await page.locator('nav a[href="#/users"]').click();
  await page.locator('button.row').first().waitFor();
  for (const width of [375, 390, 768, 1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    for (const colorScheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme });
      await page.locator('html[data-theme="' + colorScheme + '"]').waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
  }
  const loggedOut = page.waitForResponse((r) => r.url().endsWith('/session/logout'));
  await page.getByText('Sign out', { exact: true }).click();
  assert.equal((await loggedOut).status(), 204);
  assert.equal((await page.request.get('https://localhost:8543/admin/v1/session')).status(), 401);
  assert.deepEqual(issues, []);
} finally {
  await browser.close();
}
