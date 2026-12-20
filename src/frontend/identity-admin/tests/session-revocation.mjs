// Run only with the dedicated disposable completion-* Compose stack, never the ordinary preview.
import { chromium } from '@playwright/test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

const project = process.env.IDENTITY_DISPOSABLE_PROJECT ?? '';
assert.match(project, /^completion-[a-z0-9]+$/);
const admin = process.env.IDENTITY_DISPOSABLE_ADMIN ?? '';
assert.match(admin, /^completion-operator-[a-z0-9]+$/);
const compose = (args, input) => execFileSync('docker', ['compose', ...args], { encoding: 'utf8', input }).trim();
assert.match(
  compose(['-p', admin, '-f', 'docker-compose.admin.yml', 'port', 'identity-admin', '8443']),
  /^127\.0\.0\.1:8543$/,
);
const sql = (input) =>
  compose(
    [
      '-p',
      project,
      'exec',
      '-T',
      'identity-postgres',
      'psql',
      '-XAtq',
      '-v',
      'ON_ERROR_STOP=1',
      '-U',
      'identity_deployer',
      '-d',
      'sankrav_identity',
    ],
    input,
  );
const sid = randomUUID();
const phone = randomUUID();
const label = 'Shared ' + sid.slice(0, 6);
const actor = '20000000-0000-0000-0000-000000000001';
const before = sql(`SELECT security_revision FROM "AspNetUsers" WHERE "Id"='${actor}' AND "Status"='active';`);
assert.match(before, /^[1-9][0-9]*$/);
sql(`BEGIN;
INSERT INTO identity_provider_sessions
(session_id,actor,auth_time_utc,amr,mode,device_label,created_at_utc,last_seen_at_utc,
 idle_expires_at_utc,absolute_expires_at_utc,security_revision)
SELECT sid,'${actor}',now(),ARRAY['password'],'browser',label,now(),now(),now()+interval '1 hour',now()+interval '2 hours',${before}
FROM (VALUES ('${sid}','${label}'),('${phone}','Separate phone')) s(sid,label);
INSERT INTO identity_session_client_bindings
(session_id,client_id,product,subject,auth_time_utc,amr,security_revision,logout_delivery_needed,created_at_utc,last_issued_at_utc)
SELECT sid,client,product,'${actor}',now(),'password',${before},true,now(),now() FROM
(VALUES ('${sid}','retail-web-local','retail'),('${sid}','retail-test-two','retail'),
        ('${sid}','garage-web-local','garage'),('${phone}','retail-web-local','retail')) b(sid,client,product);
COMMIT;`);
const [user, password] = readFileSync('.local-certs/preview/admin/reviewer-login.txt', 'utf8').split('\n');
const code = () =>
  execFileSync('python3', ['scripts/dev/operator-code.py', '--reviewer'], { encoding: 'utf8' }).slice(0, 6);
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.name));
  await page.goto('https://localhost:8543/');
  await page.getByLabel('Operator ID').fill(user);
  await page.getByLabel('Password').fill(password);
  const first = code();
  await page.getByLabel('Authenticator code').fill(first);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.locator('button.row').filter({ hasText: 'Alice Synthetic' }).first().click();
  await page.getByRole('button', { name: 'View active sessions' }).click();
  const row = page.locator('identity-session-panel article').filter({ hasText: label });
  await row.waitFor();
  assert(!(await page.content()).includes(sid));
  await row.getByRole('button', { name: 'Review session' }).click();
  const panel = page.locator('identity-session-panel');
  await panel.getByText(/garage-web-local/).waitFor();
  await panel.getByText(/retail-test-two/).waitFor();
  await page.setViewportSize({ width: 375, height: 812 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await panel.getByLabel('Operator password').fill(password);
  for (let i = 0; i < 33 && code() === first; i++) await delay(1000);
  await panel.getByLabel('New authenticator code').fill(code());
  const response = page.waitForResponse((r) => r.url().endsWith('/revoke'));
  await panel.getByRole('button', { name: 'Revoke this session' }).click();
  assert.equal((await response).status(), 200);
  await panel.getByText('Revoked centrally.').waitFor();
  assert.deepEqual(errors, []);
  assert.equal(
    sql(`SELECT count(*) FROM identity_event_outbox WHERE logout_sid='${sid}' AND origin_product IS NULL`),
    '2',
  );
  assert.equal(
    sql(
      `SELECT count(*) FROM identity_session_client_bindings WHERE session_id='${sid}' AND revoked_at_utc IS NOT NULL`,
    ),
    '3',
  );
  assert.equal(
    sql(`SELECT count(*) FROM identity_provider_sessions WHERE session_id='${phone}' AND revoked_at_utc IS NULL`),
    '1',
  );
  assert.equal(sql(`SELECT security_revision FROM "AspNetUsers" WHERE "Id"='${actor}' AND "Status"='active'`), before);
  console.log(
    'Synthetic revocation passed: 3 bindings, 2 affected products, phone active, account revision unchanged.',
  );
} finally {
  await browser.close();
}
