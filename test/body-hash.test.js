/**
 * Tests for the page-side NIP-98 `payload` body hashing in
 * nip98-interceptor.js. The raw request body never crosses to the background
 * service worker; the page computes its SHA-256 here (the only context where
 * FormData / URLSearchParams / Blob survive intact) and ships only the digest,
 * and only after the worker has answered {needHash:true} for the request.
 *
 * The interceptor is bundled as shipped (test/helpers/interceptor-page.js) and
 * run in a vm sandbox; the bodyHash it emits on the podkey-nip98-request
 * event is captured, so this drives the genuine code path rather than a
 * reimplementation.
 */

import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { makePage } from './helpers/interceptor-page.js';

const sha256hex = (input) => createHash('sha256').update(input).digest('hex');

/** An interceptor page plus helpers for what it asked the worker. */
async function makeInterceptedPage (opts) {
  const page = await makePage(opts);
  return {
    page,
    /** Issue a fetch and return the bodyHash it sent in the second phase ('' for none). */
    async fetchAndGetHash (init) {
      page.requests.length = 0;
      await page.fetch('https://pod.test/r', init);
      return page.requests.find((r) => r.bodyHash !== undefined)?.bodyHash ?? '';
    },
    /** Issue a fetch and return whether any nip98 request was emitted. */
    async fetchEmitsRequest (input, init) {
      page.requests.length = 0;
      await page.fetch(input, init);
      return page.requests.length > 0;
    }
  };
}

describe('bodyToHashHex (NIP-98 page-side body hashing)', () => {
  let page;
  before(async () => { page = await makeInterceptedPage(); });

  it('hashes a string body to its sha-256 hex', async () => {
    const body = '{"hello":"world"}';
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body }), sha256hex(body));
  });

  it('hashes a URLSearchParams body via its serialized form', async () => {
    const params = new URLSearchParams({ a: '1', b: 'two' });
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: params }), sha256hex(params.toString()));
  });

  it('hashes a Blob body by its bytes', async () => {
    const text = 'blob-bytes-😀';
    const blob = new Blob([text]);
    const expected = sha256hex(Buffer.from(text, 'utf8'));
    assert.equal(await page.fetchAndGetHash({ method: 'PUT', body: blob }), expected);
  });

  it('hashes an ArrayBuffer body', async () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 250, 255]);
    const expected = sha256hex(Buffer.from(bytes));
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: bytes.buffer }), expected);
  });

  it('hashes a typed-array (Uint8Array) body', async () => {
    const bytes = new Uint8Array([10, 20, 30]);
    const expected = sha256hex(Buffer.from(bytes));
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: bytes }), expected);
  });

  it('respects a typed-array view offset (does not hash the whole buffer)', async () => {
    const full = new Uint8Array([0, 0, 1, 2, 3, 0]);
    const view = full.subarray(2, 5); // [1,2,3]
    const expected = sha256hex(Buffer.from([1, 2, 3]));
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: view }), expected);
  });

  it('returns "" for no body (GET)', async () => {
    assert.equal(await page.fetchAndGetHash({ method: 'GET' }), '');
  });

  it('returns "" for an empty-string body', async () => {
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: '' }), '');
  });

  it('returns "" for a FormData body (no canonical NIP-98 multipart hash)', async () => {
    // Documented decision: NIP-98 defines no canonical hash for multipart bodies,
    // so FormData is intentionally not hashed (no payload tag is added). A
    // FormData instance matches none of bodyToHashHex's recognised body types
    // (string / URLSearchParams / Blob / ArrayBuffer / typed-array) and hits the
    // `return ''` fallthrough.
    const fd = new FormData();
    fd.append('field', 'value');
    assert.equal(await page.fetchAndGetHash({ method: 'POST', body: fd }), '');
  });
});

describe('interceptor honors a page-set Authorization (no NIP-98 injection)', () => {
  let page;
  before(async () => { page = await makeInterceptedPage(); });

  it('does not emit a nip98 request when init.headers already has Authorization', async () => {
    const emitted = await page.fetchEmitsRequest('https://pod.test/r', {
      method: 'GET', headers: { Authorization: 'DPoP page-token' }
    });
    assert.equal(emitted, false, 'page-set DPoP must not be overwritten by NIP-98');
  });

  it('emits a nip98 request when no Authorization is present', async () => {
    const emitted = await page.fetchEmitsRequest('https://pod.test/r', { method: 'GET' });
    assert.equal(emitted, true);
  });
});

describe('two-phase hashing: nothing is hashed until the worker asks', () => {
  it('sends hasBody without a hash first, then the hash only after needHash', async () => {
    const { page } = await makeInterceptedPage();
    await page.fetch('https://pod.test/r', { method: 'PUT', body: 'hello' });
    assert.equal(page.requests.length, 2);
    assert.equal(page.requests[0].hasBody, true);
    assert.equal(page.requests[0].bodyHash, undefined);
    assert.equal(page.requests[1].bodyHash, sha256hex('hello'));
  });

  it('never reads a Blob body when the worker answers without needHash', async () => {
    const { page } = await makeInterceptedPage({ worker: () => ({ token: 'Nostr t' }) });
    let read = false;
    const blob = new Blob(['x']);
    blob.arrayBuffer = async () => { read = true; return new ArrayBuffer(1); };
    await page.fetch('https://pod.test/r', { method: 'PUT', body: blob });
    assert.equal(read, false, 'a request the worker would not hash must not read the Blob');
    assert.equal(page.requests.length, 1);
  });

  it('never reads a body for a request the worker will not sign', async () => {
    const { page } = await makeInterceptedPage({ worker: () => null });
    let read = false;
    const blob = new Blob(['x']);
    blob.arrayBuffer = async () => { read = true; return new ArrayBuffer(1); };
    await page.fetch('https://pod.test/r', { method: 'PUT', body: blob });
    assert.equal(read, false);
  });

  it('hashes the body of a Request input from a clone, leaving the sent body intact', async () => {
    const { page } = await makeInterceptedPage();
    const req = new Request('https://pod.test/r', { method: 'PUT', body: 'from-request' });
    await page.fetch(req);
    assert.equal(page.requests[1].bodyHash, sha256hex('from-request'));
    assert.equal(page.wire[0].body, 'from-request', 'the body still goes out');
  });

  it('does not hash a ReadableStream body (no canonical hash, no payload tag)', async () => {
    const { page } = await makeInterceptedPage();
    const stream = new ReadableStream({ start (c) { c.enqueue(new TextEncoder().encode('s')); c.close(); } });
    await page.fetch('https://pod.test/r', { method: 'PUT', body: stream, duplex: 'half' });
    assert.equal(page.requests.length, 1);
    assert.equal(page.requests[0].hasBody, false);
  });
});
