/**
 * Tests for the unsigned retry (#33). A NIP-98 Authorization header turns a
 * cross-origin GET into a non-simple request, so the browser sends a CORS
 * preflight first. Hosts that don't answer preflights (GitHub Pages) make the
 * fetch reject with a TypeError, and a public file breaks only because the
 * user is logged in. The interceptor now tries once more without its header.
 *
 * The helper is tested from src/auth-header-utils.js, and the interceptor as
 * shipped is run in a vm sandbox (test/helpers/interceptor-page.js) whose
 * network fails whenever Authorization is present, like a host with no
 * preflight support. The retry reuses the caller's own, untouched init, so no
 * header-stripping helper is needed. A host that failed this way is
 * remembered for the life of the page, for fetch and XHR alike.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { shouldRetryUnsigned } from '../src/auth-header-utils.js';
import { makePage, settle } from './helpers/interceptor-page.js';

const corsError = () => new TypeError('Failed to fetch');

describe('shouldRetryUnsigned (#33)', () => {
  it('retries a signed GET or HEAD that failed with a TypeError', () => {
    assert.equal(shouldRetryUnsigned({ method: 'GET', signed: true, error: corsError() }), true);
    assert.equal(shouldRetryUnsigned({ method: 'head', signed: true, error: corsError() }), true);
    assert.equal(shouldRetryUnsigned({ method: undefined, signed: true, error: corsError() }), true);
  });

  it('never retries when Podkey did not sign (page auth, or no key)', () => {
    assert.equal(shouldRetryUnsigned({ method: 'GET', signed: false, error: corsError() }), false);
  });

  it('never retries writes', () => {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      assert.equal(shouldRetryUnsigned({ method, signed: true, error: corsError() }), false, method);
    }
  });

  it('never retries aborts', () => {
    const ac = new AbortController();
    ac.abort();
    assert.equal(shouldRetryUnsigned({ method: 'GET', signed: true, error: corsError(), signal: ac.signal }), false);
    const abort = new DOMException('aborted', 'AbortError');
    assert.equal(shouldRetryUnsigned({ method: 'GET', signed: true, error: abort }), false);
  });

  it('matches TypeError by name, so it works across realms', () => {
    const foreign = vm.runInNewContext('new TypeError("Failed to fetch")');
    assert.equal(foreign instanceof TypeError, false);
    assert.equal(shouldRetryUnsigned({ method: 'GET', signed: true, error: foreign }), true);
  });
});

/** An interceptor page whose network rejects any request carrying Authorization. */
function makeStrictPage (opts = {}) {
  return makePage({
    ...opts,
    network: async (req) => {
      if (req.headers.get('authorization')) throw new TypeError('Failed to fetch');
      return { status: 200, redirected: false, url: req.url };
    }
  });
}

describe('interceptor: unsigned retry when a signed fetch fails (#33)', () => {
  it('a public GET still loads: signed attempt fails, unsigned retry succeeds', async () => {
    const page = await makeStrictPage();
    const res = await page.fetch('https://user.github.io/maps/sugar.json');
    assert.equal(res.status, 200);
    assert.equal(page.wire.length, 2);
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
    assert.equal(page.wire[1].headers.authorization, undefined);
  });

  it('a Request input keeps its own headers on the unsigned retry', async () => {
    const page = await makeStrictPage();
    await page.fetch(new Request('https://user.github.io/a.json', { headers: { Accept: 'text/turtle' } }));
    assert.equal(page.wire.length, 2);
    assert.equal(page.wire[1].headers.authorization, undefined);
    assert.equal(page.wire[1].headers.accept, 'text/turtle');
  });

  it('keeps the page\'s other headers on the retry', async () => {
    const page = await makeStrictPage();
    await page.fetch('https://user.github.io/a.json', { headers: { Accept: 'application/json' } });
    assert.equal(page.wire.length, 2);
    assert.equal(page.wire[1].headers.authorization, undefined);
    assert.equal(page.wire[1].headers.accept, 'application/json');
  });

  it('does not retry a POST: the error reaches the page', async () => {
    const page = await makeStrictPage();
    await assert.rejects(page.fetch('https://user.github.io/a.json', { method: 'POST', body: 'x' }), { name: 'TypeError' });
    assert.equal(page.wire.length, 1);
  });

  it('does not retry when the page set its own Authorization', async () => {
    const page = await makeStrictPage();
    await assert.rejects(page.fetch('https://user.github.io/a.json', { headers: { Authorization: 'DPoP page' } }), { name: 'TypeError' });
    assert.equal(page.wire.length, 1);
  });

  it('does not retry when Podkey did not sign', async () => {
    const page = await makeStrictPage({ worker: () => null });
    const res = await page.fetch('https://user.github.io/a.json');
    assert.equal(res.status, 200);
    assert.equal(page.wire.length, 1);
  });
});

describe('interceptor: per-origin memo of hosts that refused a signed request (#33, #35)', () => {
  it('later fetches to that origin go unsigned, with no round trip', async () => {
    const page = await makeStrictPage();
    await page.fetch('https://user.github.io/a.json');
    const asked = page.requests.length;
    page.wire.length = 0;
    await page.fetch('https://user.github.io/b.json');
    assert.equal(page.wire.length, 1, 'one attempt, not a failed signed one plus a retry');
    assert.equal(page.wire[0].headers.authorization, undefined);
    assert.equal(page.requests.length, asked, 'the extension is not asked again');
  });

  it('is keyed by origin: other hosts are still signed', async () => {
    const page = await makeStrictPage();
    await page.fetch('https://user.github.io/a.json');
    page.wire.length = 0;
    await page.fetch('https://pod.test/c.json').catch(() => {});
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
  });

  it('is not recorded when the unsigned retry fails too (host merely down)', async () => {
    const page = await makePage({ network: async () => { throw new TypeError('Failed to fetch'); } });
    await assert.rejects(page.fetch('https://down.test/a'), { name: 'TypeError' });
    page.wire.length = 0;
    await assert.rejects(page.fetch('https://down.test/b'), { name: 'TypeError' });
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
  });

  it('is shared with XHR: an XHR to a remembered origin is sent unsigned', async () => {
    const page = await makeStrictPage();
    await page.fetch('https://user.github.io/a.json');
    const xhr = page.xhr();
    xhr.open('GET', 'https://user.github.io/b.json');
    xhr.send();
    assert.equal(page.sends.length, 1, 'native send ran straight away');
    assert.equal(xhr.requestHeaders.authorization, undefined);
  });

  it('is written by XHR: a signed cross-origin GET that fails before a response', async () => {
    const page = await makeStrictPage();
    const xhr = page.xhr();
    xhr.open('GET', 'https://user.github.io/a.json');
    xhr.send();
    await settle();
    assert.equal(xhr.requestHeaders.authorization, 'Nostr signed');
    xhr.dispatchEvent(new Event('error'));
    page.wire.length = 0;
    await page.fetch('https://user.github.io/b.json');
    assert.equal(page.wire[0].headers.authorization, undefined);
  });

  it('is not written by an XHR POST', async () => {
    const page = await makeStrictPage();
    const xhr = page.xhr();
    xhr.open('POST', 'https://user.github.io/a.json');
    xhr.send('x');
    await settle();
    xhr.dispatchEvent(new Event('error'));
    page.wire.length = 0;
    await page.fetch('https://user.github.io/b.json').catch(() => {});
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
  });
});
