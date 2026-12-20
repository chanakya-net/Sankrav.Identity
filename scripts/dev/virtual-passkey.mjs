// Test-only WebAuthn authenticator. Requests never leave the isolated Chromium context.
import { chromium } from '@playwright/test';
import { createInterface } from 'node:readline';

const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  await page.route('**/*', route => route.fulfill({ contentType: 'text/html', body: '<title>WebAuthn fixture</title>' }));
  await page.goto('https://accounts.sankrav.test');
  const client = await page.context().newCDPSession(page);
  await client.send('WebAuthn.enable');
  await client.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
  for await (const line of createInterface({ input: process.stdin })) {
    const result = await page.evaluate(async options => {
      const credential = options.user
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
      return credential.toJSON();
    }, JSON.parse(line));
    process.stdout.write(JSON.stringify(result) + '\n');
  }
} finally {
  await browser.close();
}
