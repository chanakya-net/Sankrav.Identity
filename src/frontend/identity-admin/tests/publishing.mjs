// Only the isolated .NET test supplies this endpoint and synthetic factors.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const origin = (await lines.next()).value;
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
const errors = [];
async function credentials(account) {
  process.stdout.write(account + '\n');
  return JSON.parse((await lines.next()).value);
}
async function checkSignIn(page, width, colorScheme) {
  const panel = page.locator('.signin-panel');
  const trigger = page.getByRole('button', { name: 'Appearance', exact: true });
  const menu = page.locator('#signin-appearance');
  await expect(page.getByLabel('Operator ID')).toBeVisible();
  await expect(page.locator('aside')).toHaveCount(0);
  await page.evaluate(() => document.fonts.ready);
  const bounds = await panel.boundingBox();
  assert(Math.abs(bounds.x + bounds.width / 2 - width / 2) < 2);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.SIGNIN_SCREENSHOTS) {
    await page.screenshot({ path: process.env.SIGNIN_SCREENSHOTS + '/operator-' + colorScheme + '.png' });
  }
  await trigger.press('Enter');
  await expect(menu).toBeVisible();
  if (process.env.SIGNIN_SCREENSHOTS) {
    await page.screenshot({ path: process.env.SIGNIN_SCREENSHOTS + '/operator-menu-' + colorScheme + '.png' });
  }
  const box = await menu.boundingBox();
  assert(box.x >= 0 && box.x + box.width <= width);
  assert(await menu.evaluate((el) => el.scrollWidth <= el.clientWidth));
  await menu.getByText('Dark', { exact: true }).click();
  await menu.getByTitle('Lagoon').click();
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
  await expect(menu).toBeHidden();
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.locator('html')).toHaveAttribute('data-palette', 'lagoon');
  await page.setViewportSize({ width, height: 320 });
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  await trigger.click();
  const scrolled = await trigger.boundingBox();
  const popup = await menu.boundingBox();
  assert(scrolled.y >= 0 && popup.y >= scrolled.y + scrolled.height);
  await page.setViewportSize({ width, height: 850 });
  await menu.getByTitle('IB-Default').click();
  await menu.getByText('System', { exact: true }).click();
  await page.mouse.click(4, 4);
  await expect(menu).toBeHidden();
  await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme);
}

async function login(account, width, colorScheme) {
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width, height: 850 }, colorScheme });
  page.setDefaultTimeout(8000);
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(origin + '/#/applications');
  await checkSignIn(page, width, colorScheme);
  const user = await credentials(account);
  await page.getByLabel('Operator ID').fill(user.Name);
  await page.getByLabel('Password', { exact: true }).fill(user.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(user.Code);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.locator('identity-registration-drafts').waitFor();
  await expect(page.locator('aside nav')).toBeVisible();
  await expect(page.locator('.signin-shell')).toHaveCount(0);
  return page;
}
async function button(page, name) {
  const target = page.getByRole('button', { name, exact: true });
  await expect(target).toBeEnabled();
  await target.click();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
}
// The buttons of a form share the left edge of its fields, never touch, and stay in one row while there is room.
async function checkLayout(page, name) {
  const form = page.locator('form', { has: page.getByLabel('Authenticator code', { exact: true }) });
  await expect(form).toBeVisible();
  const { field, buttons, width } = await form.evaluate((el) => {
    const edges = (item) => item.getBoundingClientRect().toJSON();
    return {
      field: edges(el.querySelector('input[type=password]')),
      buttons: [...el.querySelectorAll('button')].map(edges),
      width: innerWidth,
    };
  });
  assert(Math.abs(buttons[0].left - field.left) < 1, name + ': buttons do not line up with the fields');
  for (const [i, next] of buttons.slice(1).entries()) {
    const gap = next.top > buttons[i].top ? next.top - buttons[i].bottom : next.left - buttons[i].right;
    assert(gap >= 8, name + ': buttons touch');
    if (width > 1000) assert.equal(next.top, buttons[i].top, name + ': buttons are not in one row');
  }
  if (process.env.SIGNIN_SCREENSHOTS) {
    await page.screenshot({ path: process.env.SIGNIN_SCREENSHOTS + '/form-' + name + '.png', fullPage: true });
  }
}
async function confirm(page, action) {
  await button(page, action);
  await checkLayout(page, action.toLowerCase().replaceAll(' ', '-'));
  await page.getByLabel('Reason for this action').fill('Reviewed server details');
  const user = await credentials('reviewer');
  await page.getByLabel('Password', { exact: true }).fill(user.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(user.Code);
  await page.getByLabel('I reviewed the application').check();
  await button(page, action);
}
async function checkAutosave(page) {
  const name = page.getByLabel('Application name', { exact: true });
  const saved = page.getByText('Saved', { exact: true });
  const navigations = [];
  const track = (frame) => navigations.push(frame.url());
  page.on('framenavigated', track);
  await name.fill('Tst Inventory');
  await expect(saved).toBeVisible();
  await name.evaluate((el) => {
    el.scrollIntoView({ block: 'center' });
    el.setSelectionRange(1, 1);
  });
  const position = await page.evaluate(() => window.scrollY);
  await page.route('**/application-setups/*', (route) => route.fulfill({ status: 503 }), { times: 1 });
  await name.press('e');
  await expect(page.getByText(/We could not confirm the change/)).toBeVisible();
  await expect(name).toBeFocused();
  assert.equal(await name.evaluate((el) => el.selectionStart), 2);
  assert.equal(await page.evaluate(() => window.scrollY), position);
  await name.press('Backspace');
  await expect(saved).toBeVisible();
  await name.press('e');
  await expect(saved).toBeVisible();
  await expect(name).toHaveValue('Test Inventory');
  await expect(name).toBeFocused();
  assert.equal(await name.evaluate((el) => el.selectionStart), 2);
  assert.equal(await page.evaluate(() => window.scrollY), position);
  page.off('framenavigated', track);
  assert.deepEqual(navigations, []);
}
async function refreshServers(page) {
  const refresh = page.waitForResponse((r) => r.url().endsWith('/admin/v1/servers') && r.request().method() === 'GET');
  await button(page, 'Refresh status');
  assert.equal((await refresh).status(), 200);
  await expect(page.getByRole('button', { name: 'Refresh status' })).toBeEnabled();
}
async function submitOther(page) {
  await button(page, 'Add server');
  await page.getByLabel('Server ID', { exact: true }).fill('test-web-other');
  await page.getByLabel('Owning team', { exact: true }).fill('Test Operations');
  await page.getByLabel(/Client certificate fingerprint/).fill('CD'.repeat(32));
  await page.getByLabel('Public web address').fill('https://other.sankrav.test');
  await page.getByLabel('Private receiver address').fill('https://internal.sankrav.test');
  await button(page, 'Review details');
  const user = await credentials('operator');
  await page.getByLabel('Password', { exact: true }).fill(user.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(user.Code);
  await button(page, 'Send request');
  await expect(page.getByText(/Waiting for the backend/)).toBeVisible();
}
async function decideServer(page, approve) {
  const action = page.getByRole('button', { name: 'Approve', exact: true });
  if (approve) {
    await expect(async () => {
      await refreshServers(page);
      await expect(action).toBeEnabled({timeout: 500});
    }).toPass({timeout: 12000});
  } else {
    await expect(action).toBeDisabled();
  }
  await button(page, approve ? 'Approve' : 'Reject');
  const form = page.locator('identity-server-decision');
  await expect(form.getByText((approve ? 'AB' : 'CD').repeat(32))).toBeVisible();
  await expect(form.getByText(/Requested by operator/)).toBeVisible();
  if (approve) {
    await expect(form.getByText('https://second.sankrav.test', { exact: true })).toBeVisible();
    await expect(form.getByText('192.0.2.2', { exact: true })).toBeVisible();
  }
  await checkLayout(page, approve ? 'approve-server' : 'reject-server');
  const evidence = form.getByLabel('Evidence reference');
  await evidence.fill('https://example.test');
  assert.equal(await evidence.evaluate((input) => input.validity.valid), false);
  await evidence.fill(approve ? 'inventory-test-01' : 'inventory-test-02');
  await form.getByRole('checkbox').check();
  const user = await credentials('reviewer');
  await form.getByLabel('Password', { exact: true }).fill(user.Password);
  await form.getByLabel('Authenticator code', { exact: true }).fill(user.Code);
  await button(page, approve ? 'Confirm approval' : 'Confirm rejection');
  await expect(page.getByText(approve ? 'Server approved.' : 'Server request rejected.', { exact: true }))
    .toBeVisible({timeout: 22000});
}
async function checkServers(page) {
  await page.route('**/admin/v1/servers', async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), zone: '' } });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Save and open Servers' }).press('Enter');
  await expect(page.getByRole('heading', { name: 'Servers', exact: true })).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('Publishing:Zone');
  await expect(page.getByRole('button', { name: 'Add server' })).toHaveCount(0);
  await button(page, 'Refresh status');
  await button(page, 'Add server');
  await page.getByLabel('Server ID', { exact: true }).fill('test-web-local');
  await page.getByLabel('Owning team', { exact: true }).fill('Test Operations');
  await page.getByLabel(/Client certificate fingerprint/).fill('ab:'.repeat(31) + 'ab');
  await page.getByLabel('Public web address').fill('https://web.sankrav.test');
  const receiver = page.getByLabel('Private receiver address');
  await receiver.fill('https://web.sankrav.test');
  await button(page, 'Review details');
  await expect(receiver).toBeFocused();
  await expect(receiver).toHaveAccessibleDescription(/different private HTTPS/);
  await receiver.fill('https://events.sankrav.test');
  const extra = page.getByLabel('Additional web addresses (optional)');
  await extra.fill('https://web.sankrav.test');
  await button(page, 'Review details');
  await expect(extra).toBeFocused();
  await extra.fill('https://second.sankrav.test');
  await button(page, 'Review details');
  await expect(page.getByText('AB'.repeat(32))).toBeVisible();
  await button(page, 'Edit details');
  await expect(receiver).toHaveValue('https://events.sankrav.test');
  await expect(extra).toHaveValue('https://second.sankrav.test');
  await button(page, 'Review details');
  await checkLayout(page, 'request-server');
  const user = await credentials('operator');
  await page.getByLabel('Password', { exact: true }).fill(user.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(user.Code);
  await button(page, 'Send request');
  await expect(page.getByText(/Request recorded/)).toBeVisible();
  await refreshServers(page);
  await expect(page.getByText(/Request recorded/)).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^(Approve|Reject)$/ })).toHaveCount(0);
  const platform = await login('reviewer', 360, 'light');
  await platform.getByRole('link', { name: 'Servers', exact: true }).click();
  await decideServer(platform, true);
  await refreshServers(page);
  const server = page.getByRole('article').filter({ hasText: 'test-web-local' });
  await server.getByRole('button', { name: 'Update server' }).click();
  await expect(page.getByLabel('Server ID')).not.toBeEditable();
  await expect(page.getByLabel('Owning team')).not.toBeEditable();
  await expect(extra).toHaveValue('https://second.sankrav.test');
  await page.getByLabel(/Client certificate fingerprint/).fill('DE'.repeat(32));
  await button(page, 'Review details');
  await expect(page.getByText('DE'.repeat(32))).toBeVisible();
  await button(page, 'Edit details');
  await button(page, 'Review details');
  await expect(page.getByRole('button', { name: 'Send update for review' })).toBeVisible();
  await button(page, 'Cancel');
  await server.getByRole('button', { name: 'Request renewal' }).click();
  await expect(page.getByText('https://second.sankrav.test', { exact: true })).toBeVisible();
  await button(page, 'Cancel');
  await submitOther(page);
  await refreshServers(platform);
  await decideServer(platform, false);
  await platform.close();
  await refreshServers(page);
  await page.getByText('Previous requests').click();
  await expect(page.getByText('Reviewed by reviewer')).toHaveCount(2);
  await submitOther(page);
  await button(page, 'Withdraw request');
  const again = await credentials('operator');
  await page.getByLabel('Password', { exact: true }).fill(again.Password);
  await page.getByLabel('Authenticator code', { exact: true }).fill(again.Code);
  await button(page, 'Confirm withdrawal');
  await expect(page.getByText('Request withdrawn.')).toBeVisible();
  await button(page, 'Return to saved draft');
  await expect(page.getByLabel('Application name')).toHaveValue('Test Inventory');
  await expect(page.getByRole('option', { name: /test-web-local/ })).toHaveCount(1);
  await expect(page.getByLabel('Product name')).toHaveValue('inventory');
}
async function checkNames(page) {
  const product = page.getByLabel('Product name', { exact: true });
  const client = page.getByLabel('Client name', { exact: true });
  const exit = page.getByRole('button', { name: 'Save and exit' });
  await product.fill('Retail');
  await expect(product).toHaveValue('retail');
  await expect(client).toHaveValue('retail-web-development');
  await client.fill('My_Client');
  await expect(client).toHaveAttribute('aria-invalid', 'true');
  await expect(client).toHaveAccessibleDescription(/lowercase letters, digits and hyphens/);
  await expect(exit).toBeDisabled();
  await client.fill('My-Client');
  await product.fill('Inventory');
  await expect(client).toHaveValue('my-client');
  await client.fill('');
  // The isolated fixture already has a Retail registration.
  await product.fill('RetailDemo');
  await expect(page.getByText('Saved', { exact: true })).toBeVisible();
  await expect(product).toBeFocused();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByText(/No approved server is available/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Set return addresses' })).toBeDisabled();
  await button(page, 'Save and exit');
  await button(page, 'Test Inventory');
  await expect(product).toHaveValue('retaildemo');
  await expect(client).toHaveValue('retaildemo-web-development');
  await product.fill('Admin');
  await button(page, 'Set return addresses');
  await expect(product).toHaveAccessibleDescription(/reserved/);
  await expect(product).toBeFocused();
  await product.fill('Retail');
  await page.getByLabel('Owning team and approved server').selectOption('inventory-server');
  await button(page, 'Set return addresses');
  await expect(page.getByText(/product or client name is unavailable/)).toBeVisible();
  await expect(product).toBeVisible();
  await expect(page.getByLabel('Public web address')).toHaveCount(0);
  await product.fill('Inventory');
  await expect(client).toHaveValue('inventory-web-development');
}
try {
  const page = await login('operator', 360, 'dark');
  await page.route('**/application-setups', async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), directory: [] } });
  });
  await button(page, 'Publish your first application');
  await page.getByLabel('Application name').fill('Test Inventory');
  await page.unroute('**/application-setups');
  await checkAutosave(page);
  await checkNames(page);
  await checkServers(page);
  await page.getByLabel('Owning team and approved server').selectOption('inventory-server');
  await button(page, 'Set return addresses');
  await expect(page.getByLabel('Public web address')).toBeEditable();
  await button(page, 'Save and exit');
  await button(page, 'Test Inventory');
  await page.getByLabel('Public web address').waitFor();
  await button(page, 'Choose private connections');
  await button(page, 'Choose sign-in options');
  await page.getByLabel('Can this app invite people?').check();
  await page.getByLabel('Invitation lifetime in days').fill('7');
  await button(page, 'Review server connection');
  await button(page, 'Review changes');
  await page.getByLabel('Reason for this registration').fill('Test registration');
  await page.getByLabel('I reviewed the application').check();
  await button(page, 'Send for review');
  await page.getByText('Awaiting independent review').waitFor();
  assert.equal(await page.getByRole('button', { name: 'Approve submission' }).count(), 0);
  const reviewer = await login('reviewer', 1440, 'light');
  await button(reviewer, 'Test Inventory');
  await confirm(reviewer, 'Approve submission');
  await confirm(reviewer, 'Check and publish');
  await reviewer.getByText(/Waiting for a worker/).waitFor();
  assert.deepEqual(errors, []);
} finally {
  input.close();
  await browser.close();
}
