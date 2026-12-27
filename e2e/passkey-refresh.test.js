import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import test from 'node:test';
import chromium from '@sparticuz/chromium';
import { chromium as playwright } from 'playwright-core';

const root = fileURLToPath(new URL('../', import.meta.url));
const djangoClient = readFileSync(new URL('./django_client.py', import.meta.url), 'utf8');

// Keep a single Django session across navigation and WebAuthn requests.
function startDjango(t) {
  const process = spawn('docker', [
    'compose', 'run', '--rm', '--no-deps', '-T', 'django',
    'uv', 'run', './manage.py', 'shell', '-c', djangoClient,
  ], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'] });
  const closed = once(process, 'close');
  const replies = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
  t.after(async () => {
    process.stdin.end();
    const [code] = await closed;
    assert.equal(code, 0, 'Django test client exited unexpectedly');
  });

  return async (request, path) => {
    process.stdin.write(JSON.stringify({
      path,
      method: request.method(),
      body: request.postData(),
    }) + '\n');
    const reply = await replies.next();
    assert.ok(!reply.done, 'Django stopped before responding');
    return JSON.parse(reply.value);
  };
}

async function assertMessage(page, selector, expected) {
  await page.waitForFunction(
    ([target, text]) => document.querySelector(target)?.textContent.trim() === text,
    [selector, expected],
  );
  assert.equal((await page.locator(selector).innerText()).trim(), expected);
}

test('Passkey refresh replaces the ES256 credential on the authenticator and RP', async (t) => {
  const browser = await playwright.launch({
    args: chromium.args,
    executablePath: await chromium.executablePath(),
    headless: true,
  });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  const runId = new Date().toISOString().replaceAll(':', '-');
  const screenshotDir = fileURLToPath(new URL(`./screenshots/${runId}/`, import.meta.url));
  mkdirSync(screenshotDir, { recursive: true });
  t.diagnostic(`Screenshots: ${screenshotDir}`);

  async function capture(name) {
    await page.screenshot({
      path: join(screenshotDir, `${name}.png`),
      fullPage: true,
      animations: 'disabled',
    });
  }

  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  const django = startDjango(t);
  let rpCredentialIds;
  const registrations = [];
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== 'https://localhost') return route.abort();
    const path = decodeURIComponent(url.pathname);
    if (path.startsWith('/static/')) {
      return route.fulfill({ path: root + '_app/homepage' + path });
    }
    if (!['/', '/profile', '/registration/options', '/registration/verification',
      '/authentication/options', '/authentication/verification'].includes(path)) {
      return route.abort();
    }
    if (path === '/registration/verification' && rpCredentialIds) {
      await capture('04-refresh-verification');
    }
    const { credentialIds, evidence, ...response } = await django(request, path);
    if (credentialIds) rpCredentialIds = credentialIds;
    if (evidence) {
      const stage = registrations.length === 0 ? 'initial' : 'refresh';
      const { algorithm, coseAlgorithm } = evidence.decodedAttestation;
      registrations.push(evidence);
      writeFileSync(
        join(screenshotDir, `${stage}-attestation.json`),
        JSON.stringify(evidence, null, 2) + '\n',
      );
      t.diagnostic(`${stage}: ${algorithm} (COSE ${coseAlgorithm})`);
    }
    return route.fulfill(response);
  });

  async function currentCredentialId() {
    const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    assert.equal(credentials.length, 1, 'Expected one passkey on the virtual authenticator');
    assert.equal(credentials[0].isResidentCredential, true);
    return Buffer.from(credentials[0].credentialId, 'base64').toString('base64url');
  }

  await page.goto('https://localhost/');
  await page.locator('#input-email').fill('refresh-e2e');
  await capture('01-registration');
  await page.locator('#register-button').click();
  await assertMessage(page, '[aria-live="polite"]', 'Success! Now try to authenticate...');
  await capture('02-registration-success');
  const oldId = await currentCredentialId();

  await page.locator('#login-button').click();
  await assertMessage(page, 'header h3', "You're logged in!");
  await capture('03-refresh-prompt');
  assert.deepEqual(rpCredentialIds, [oldId]);

  await page.getByRole('button', { name: 'Register a new passkey' }).click();
  await assertMessage(page, '#refresh-status', 'Your new passkey is registered.');
  await capture('05-refresh-success');
  const newId = await currentCredentialId();
  assert.notEqual(newId, oldId, 'The authenticator should have replaced the old passkey');

  assert.equal(registrations.length, 2);
  const [initial, refreshed] = registrations;
  assert.equal(initial.decodedAttestation.credentialId, oldId);
  assert.equal(refreshed.decodedAttestation.credentialId, newId);
  assert.equal(initial.decodedAttestation.coseAlgorithm, -7, 'Expected ES256 at registration');
  assert.ok(
    [-50, -49, -48].includes(refreshed.decodedAttestation.coseAlgorithm),
    'Expected ML-DSA after refresh',
  );
  for (const { registrationResponse, decodedAttestation } of registrations) {
    assert.equal(registrationResponse.response.publicKeyAlgorithm, decodedAttestation.coseAlgorithm);
  }

  // The profile was rendered before refresh. Reload it to read the RP's current state.
  await page.reload();
  await capture('06-updated-profile');
  assert.ok(rpCredentialIds.includes(newId), 'The RP did not save the new passkey');
  assert.ok(!rpCredentialIds.includes(oldId), 'The RP still lists the old passkey after refresh');
  assert.equal(rpCredentialIds.length, 1);
});
