/**
 * Podkey smoke test: loads the unpacked build in a real Chrome and checks the
 * two things nothing else exercises, that the service worker starts and that a
 * page gets `window.nostr`. It stops short of anything that needs the approval
 * window clicked. Not part of `npm test`: it needs a browser, so CI runs it as
 * its own job (`npm run smoke`).
 *
 * CHROME_PATH   the Chrome to drive (default /usr/bin/google-chrome)
 * EXTENSION_DIR the unpacked build (default dist/podkey)
 */
import http from 'node:http';
import path from 'node:path';
import { existsSync } from 'node:fs';
import puppeteer from 'puppeteer-core';

const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome';
const extensionDir = path.resolve(process.env.EXTENSION_DIR || 'dist/podkey');
const TIMEOUT = 20000;

if (!existsSync(path.join(extensionDir, 'manifest.json'))) throw new Error(`no manifest.json in ${extensionDir}`);
if (!existsSync(chromePath)) throw new Error(`no Chrome at ${chromePath}`);

// A plain http page on localhost: content scripts match <all_urls>, and the
// provider is not injected into chrome:// or about: pages.
const server = http.createServer((_req, res) => {
  res.setHeader('content-type', 'text/html');
  res.end('<!doctype html><title>Podkey smoke</title><p>smoke</p>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/`;

let browser;
let failed = false;
const check = (ok, what) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) failed = true;
};

try {
  // pipe + enableExtensions loads the folder through DevTools, which is the
  // route that keeps working in branded Chrome (it ignores --load-extension).
  browser = await puppeteer.launch({
    executablePath: chromePath,
    headless: true,
    pipe: true,
    enableExtensions: [extensionDir],
    args: ['--no-sandbox']
  });

  const worker = await browser.waitForTarget(
    t => t.type() === 'service_worker' && t.url().startsWith('chrome-extension://'),
    { timeout: TIMEOUT }
  ).catch(() => null);
  check(Boolean(worker), 'the service worker starts');

  const page = await browser.newPage();
  // Scripts registered at run time on first install can land after the first
  // navigation, so reload a couple of times before calling it a failure.
  let provider = false;
  for (let attempt = 0; attempt < 3 && !provider; attempt++) {
    await page.goto(url, { waitUntil: 'load' });
    provider = await page.waitForFunction(
      () => typeof globalThis.nostr?.getPublicKey === 'function',
      { timeout: attempt === 2 ? TIMEOUT : 5000 }
    ).then(() => true, () => false);
  }
  check(provider, 'window.nostr.getPublicKey exists on a local http page');
} catch (e) {
  console.error(e);
  failed = true;
} finally {
  await browser?.close();
  server.close();
}
process.exit(failed ? 1 : 0);
