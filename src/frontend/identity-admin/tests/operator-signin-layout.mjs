// Read-only visual regression against a disposable guided lab, with an isolated certificate pin.
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { chromium, expect } from '@playwright/test';

const root = process.env.GUIDED_LAB_ROOT ?? process.cwd();
const lab = root + '/.local-certs/guided-lab/';
const env = readFileSync(lab + 'compose.env', 'utf8');
const port = (name) => Number(env.match(new RegExp('^GUIDED_' + name + '=(\\d+)$', 'm'))[1]);
const host = 'accounts-lab.sankrav.test';
const pin = new X509Certificate(readFileSync(lab + 'tls.pem')).publicKey.export({ type: 'spki', format: 'der' });
const browser = await chromium.launch({
  args: [
    '--host-resolver-rules=MAP ' + host + ' 127.0.0.1',
    '--ignore-certificate-errors-spki-list=' + createHash('sha256').update(pin).digest('base64'),
  ],
});
const page = await browser.newPage({ viewport: { width: 1360, height: 840 }, colorScheme: 'light' });
page.setDefaultTimeout(10000);
const faults = [];
page.on('pageerror', (e) => faults.push(e.name));
page.on('console', (e) => {
  if (e.text().includes('Content Security Policy')) faults.push('CSP');
});

async function capture(name) {
  await page.evaluate(() => document.fonts.ready);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name);
  if (process.env.GUIDED_SCREENSHOTS)
    await page.screenshot({
      path: process.env.GUIDED_SCREENSHOTS + '/' + name + '.png',
      fullPage: true,
      animations: 'disabled',
    });
}
async function signIn() {
  const url = 'https://' + host + ':' + port('TLS') + '/Account/SignIn';
  await page.goto(url);
  await expect(page.locator('.entry-layout .portal-header .brand')).toBeVisible();
  const panel = await page.locator('main .auth-panel').boundingBox();
  assert(Math.abs(panel.x + panel.width / 2 - 680) < 2);
  await capture('customer-signin');
  const picker = page.locator('.appearance-picker summary');
  const pickerHeight = (await picker.boundingBox()).height;
  await picker.press('Enter');
  assert.equal((await picker.boundingBox()).height, pickerHeight);
  await page.locator('[data-mode="dark"]').click();
  await page.locator('[data-swatch="lagoon"]').click();
  await page.keyboard.press('Escape');
  await expect(picker).toBeFocused();
  await expect(page.locator('.appearance')).toBeHidden();
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.locator('html')).toHaveAttribute('data-palette', 'lagoon');
  for (const width of [1024, 740, 600, 390, 360, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await picker.click();
    await capture('appearance-' + width);
    await page.mouse.click(4, 4);
    await expect(page.locator('.appearance')).toBeHidden();
  }
  await page.locator('#portal-lang-select').selectOption('kn-IN');
  await page.locator('.lang-apply').click();
  await expect(page.locator('html')).toHaveAttribute('lang', 'kn-IN');
  await capture('signin-kn');
  for (const entry of ['ForgotPassword', 'Create']) {
    await page.goto(url.replace('SignIn', entry));
    await expect(page.locator('.entry-layout .portal-header .lang-switcher')).toBeVisible();
    await expect(picker).toBeVisible();
  }
}
async function operators() {
  await page.setViewportSize({ width: 1360, height: 840 });
  await page.goto('https://localhost:' + port('ADMIN') + '/#/operators');
  const login = lab + 'admin/login.txt';
  const [name, password] = readFileSync(login, 'utf8').split('\n');
  await page.getByLabel('Operator ID').fill(name);
  await page.getByLabel('Password', { exact: true }).fill(password);
  const code = execFileSync(
    'python3',
    [
      '-c',
      [
        'import base64,time,hmac,struct,sys',
        's=base64.b32decode(open(sys.argv[1]).read().splitlines()[2])',
        'm=hmac.digest(s,struct.pack(">Q",int(time.time())//30),"sha1")',
        'i=m[-1]&15',
        'print(f"{(int.from_bytes(m[i:i+4],\'big\')&2147483647)%1000000:06d}")',
      ].join('\n'),
      login,
    ],
    { encoding: 'utf8' },
  );
  await page.getByLabel('Authenticator code').fill(code.trim());
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const toggle = page.locator('.access-toggle').first();
  await expect(toggle).toBeVisible();
  const area = page.locator('identity-operators');
  await expect(area).not.toContainText(/operators\.[a-z]/);
  await expect(area.getByText('All products')).toHaveCount(2);
  await capture('operators');
  await toggle.press('Enter');
  await expect(area.locator('.grant-list li')).toHaveCount(Number.parseInt(await toggle.innerText(), 10));
  await capture('operators-expanded');
  await toggle.press('Space');
  await expect(area.locator('.grant-list')).toHaveCount(0);
  await area.getByRole('button', { name: 'Invite operator' }).click();
  await expect(area.getByLabel('Operator name')).toBeVisible();
  await expect(area).not.toContainText(/operators\.[a-z]/);
  await area.getByRole('button', { name: 'Cancel', exact: true }).click();
  const select = area.getByLabel('Choose an operator for recovery');
  await select.selectOption({ index: 1 });
  await expect(area).not.toContainText(/operators\.[a-z]/);
  await area.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(select).toHaveValue('');
  await page.emulateMedia({ colorScheme: 'dark' });
  for (const width of [1180, 940, 700, 390, 360, 320]) {
    await page.setViewportSize({ width, height: 850 });
    await capture('operators-' + width);
  }
  await toggle.click();
  await capture('mobile-permissions');
}
try {
  await signIn();
  await operators();
  assert.deepEqual(faults, []);
  console.log('Sign-in and Operators layout checks passed');
} finally {
  await browser.close();
}
