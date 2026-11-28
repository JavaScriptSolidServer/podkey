/**
 * Tests for the NIP-98 interceptor as it ships (bundled, run in a vm sandbox
 * by test/helpers/interceptor-page.js). The fake network builds a real
 * `new Request(input, init)`, so header replacement and Request inputs behave
 * as in a browser. Covers #5, #9, #35 and the state-driven behaviour of the
 * 0.0.13 bridge contract.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { makePage, settle } from './helpers/interceptor-page.js';

describe('fetch never writes into the caller\'s init or headers (#5 case 2, #35)', () => {
  it('leaves a caller\'s plain headers object alone on the first attempt', async () => {
    const page = await makePage();
    const headers = { Accept: 'text/turtle' };
    const init = { headers };
    await page.fetch('https://pod.test/r', init);
    assert.deepEqual(headers, { Accept: 'text/turtle' });
    assert.equal(init.headers, headers);
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
    assert.equal(page.wire[0].headers.accept, 'text/turtle');
  });

  it('leaves a Headers instance alone', async () => {
    const page = await makePage();
    const headers = new Headers({ Accept: 'text/turtle' });
    await page.fetch('https://pod.test/r', { headers });
    assert.equal(headers.has('authorization'), false);
  });

  it('keeps the page\'s DPoP in its own headers across the 401 retry', async () => {
    const page = await makePage({
      network: async (req, _info, n) => ({ status: n === 1 ? 401 : 200, redirected: false, url: req.url })
    });
    const headers = { Authorization: 'DPoP page-token', Accept: 'a' };
    const init = { headers };
    const res = await page.fetch('https://pod.test/r', init);
    assert.equal(res.status, 200);
    assert.equal(page.wire.length, 2);
    assert.equal(page.wire[0].headers.authorization, 'DPoP page-token', 'first attempt is the page\'s own');
    assert.equal(page.wire[1].headers.authorization, 'Nostr signed');
    assert.deepEqual(headers, { Authorization: 'DPoP page-token', Accept: 'a' }, 'the caller\'s object is untouched');
  });
});

describe('page-set Authorization is respected (#5 case 1)', () => {
  it('headers: undefined counts as absent, so a Request\'s own DPoP stands', async () => {
    const page = await makePage();
    const req = new Request('https://pod.test/r', { headers: { Authorization: 'DPoP request-token' } });
    await page.fetch(req, { headers: undefined });
    assert.equal(page.requests.length, 0, 'no signing round trip');
    assert.equal(page.wire[0].headers.authorization, 'DPoP request-token');
  });
});

describe('a signed Request input keeps its own headers (#35)', () => {
  it('Accept and If-Match survive the signature', async () => {
    const page = await makePage();
    const req = new Request('https://pod.test/r', { headers: { Accept: 'text/turtle', 'If-Match': '"v1"' } });
    await page.fetch(req);
    assert.equal(page.wire[0].headers.authorization, 'Nostr signed');
    assert.equal(page.wire[0].headers.accept, 'text/turtle');
    assert.equal(page.wire[0].headers['if-match'], '"v1"');
  });
});

describe('request targets (#35)', () => {
  it('resolves a relative URL against document.baseURI and drops the fragment', async () => {
    const page = await makePage({ base: 'https://pod.test/dir/page' });
    await page.fetch('../profile/card#me');
    assert.equal(page.requests[0].url, 'https://pod.test/profile/card');
  });

  it('sends the method as the page gave it', async () => {
    const page = await makePage();
    await page.fetch('https://pod.test/r', { method: 'get' });
    assert.equal(page.requests[0].method, 'get');
  });

  it('hands a non-http(s) target to the native fetch unsigned', async () => {
    const page = await makePage({ network: async (req) => ({ status: 200, redirected: false, url: req.url }) });
    await page.fetch('data:text/plain,hi');
    assert.equal(page.requests.length, 0);
  });
});

describe('401 retry of a Request input (#9)', () => {
  const putRequest = () => new Request('https://pod.test/r', {
    method: 'PUT', body: 'hello', headers: { 'Content-Type': 'text/plain' }
  });

  it('retries the same PUT with its body and Content-Type, not a bare GET', async () => {
    const page = await makePage({
      network: async (req, _info, n) => ({ status: n === 1 ? 401 : 200, redirected: false, url: req.url })
    });
    const res = await page.fetch(putRequest());
    assert.equal(res.status, 200);
    assert.equal(page.wire.length, 2);
    const retry = page.wire[1];
    assert.equal(retry.method, 'PUT');
    assert.equal(retry.body, 'hello');
    assert.equal(retry.headers['content-type'], 'text/plain');
    assert.equal(retry.headers.authorization, 'Nostr signed');
  });

  it('signs the retry for the redirected endpoint and sends it there, body intact', async () => {
    const page = await makePage({
      network: async (req, _info, n) => n === 1
        ? { status: 401, redirected: true, url: 'https://other.test/final' }
        : { status: 200, redirected: false, url: req.url }
    });
    await page.fetch(putRequest());
    assert.equal(page.requests.at(-1).url, 'https://other.test/final');
    assert.equal(page.wire[1].url, 'https://other.test/final');
    assert.equal(page.wire[1].method, 'PUT');
    assert.equal(page.wire[1].body, 'hello');
  });

  it('returns the original 401 when the body is a ReadableStream that cannot be replayed', async () => {
    const page = await makePage({ network: async (req) => ({ status: 401, redirected: false, url: req.url }) });
    const stream = new ReadableStream({ start (c) { c.enqueue(new TextEncoder().encode('s')); c.close(); } });
    const res = await page.fetch('https://pod.test/r', { method: 'PUT', body: stream, duplex: 'half' });
    assert.equal(res.status, 401);
    assert.equal(page.wire.length, 1, 'no second attempt');
  });

  it('re-sends an init body (string) on the retry', async () => {
    const page = await makePage({
      network: async (req, _info, n) => ({ status: n === 1 ? 401 : 200, redirected: false, url: req.url })
    });
    await page.fetch('https://pod.test/r', { method: 'POST', body: 'again' });
    assert.equal(page.wire[1].body, 'again');
    assert.equal(page.wire[1].method, 'POST');
  });
});

describe('state-driven behaviour (bridge contract)', () => {
  it('nip98 false: native fetch, no round trip, no hashing, one notice per target origin', async () => {
    const page = await makePage({ state: { nip98: false, sidestr: false } });
    let read = false;
    const blob = new Blob(['x']);
    blob.arrayBuffer = async () => { read = true; return new ArrayBuffer(1); };
    await page.fetch('https://pod.test/a', { method: 'PUT', body: blob });
    await page.fetch('https://pod.test/b');
    await page.fetch('https://other.test/c');
    assert.equal(page.requests.length, 0);
    assert.equal(read, false);
    assert.deepEqual(page.notices.map((n) => n.targetOrigin), ['https://pod.test', 'https://other.test']);
    assert.equal(page.wire[0].headers.authorization, undefined);
  });

  it('turns signing back on when a later state says so', async () => {
    const page = await makePage({ state: { nip98: false, sidestr: false } });
    await page.fetch('https://pod.test/a');
    page.setState({ nip98: true, sidestr: false });
    await page.fetch('https://pod.test/b');
    assert.equal(page.wire[1].headers.authorization, 'Nostr signed');
  });

  it('before any state, acts as on but gives up after about a second', async () => {
    const page = await makePage({ state: null, worker: () => undefined });
    const started = Date.now();
    const res = await page.fetch('https://pod.test/a');
    const took = Date.now() - started;
    assert.equal(res.status, 200);
    assert.equal(page.requests.length, 1, 'it did ask');
    assert.ok(took >= 900 && took < 1900, `waited ${took} ms`);
    assert.equal(page.wire[0].headers.authorization, undefined);
  });

  it('the worker answering null leaves the request unsigned', async () => {
    const page = await makePage({ worker: () => null });
    await page.fetch('https://pod.test/a');
    assert.equal(page.wire[0].headers.authorization, undefined);
  });
});

describe('XHR', () => {
  it('synchronous XHR goes straight to the native send, unsigned', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a', false);
    const ret = xhr.send();
    assert.equal(ret, undefined);
    assert.equal(page.sends.length, 1, 'sent before send() returned');
    assert.equal(xhr.requestHeaders.authorization, undefined);
    assert.equal(page.requests.length, 0);
  });

  it('open(m, u, undefined) is synchronous too (the async argument is read by position)', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a', undefined);
    xhr.send();
    assert.equal(page.sends.length, 1);
    assert.equal(page.requests.length, 0);
  });

  it('asynchronous send returns undefined, signs, then sends', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('GET', '/a#frag');
    const ret = xhr.send();
    assert.equal(ret, undefined, 'send is not async');
    assert.equal(page.sends.length, 0, 'deferred until the answer');
    await settle();
    assert.equal(page.sends.length, 1);
    assert.equal(xhr.requestHeaders.authorization, 'Nostr signed');
    assert.equal(page.requests[0].url, 'https://app.test/a');
  });

  it('abort() before the deferred send cancels it, with no unhandled rejection', async () => {
    const unhandled = [];
    const onUnhandled = (e) => unhandled.push(e);
    process.on('unhandledRejection', onUnhandled);
    try {
      const page = await makePage();
      const xhr = page.xhr();
      const fired = [];
      for (const type of ['abort', 'loadend']) xhr.addEventListener(type, () => fired.push(type));
      xhr.open('GET', 'https://pod.test/a');
      xhr.send();
      xhr.abort();
      assert.deepEqual(fired, ['abort', 'loadend'], 'the page hears what abort() after send() fires');
      await settle();
      assert.equal(page.sends.length, 0, 'the aborted request never goes out');
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('a second send() while the first is pending throws InvalidStateError', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a');
    xhr.send();
    assert.throws(() => xhr.send(), { name: 'InvalidStateError' });
    await settle();
    assert.equal(page.sends.length, 1);
  });

  it('keeps the page\'s own Authorization, even one set after send()', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a');
    xhr.setRequestHeader('Authorization', 'DPoP page');
    xhr.send();
    assert.equal(page.sends.length, 1);
    assert.equal(page.requests.length, 0);
    assert.equal(xhr.requestHeaders.authorization, 'DPoP page');
  });

  it('hashes an XHR body only after needHash', async () => {
    const page = await makePage();
    const xhr = page.xhr();
    xhr.open('PUT', 'https://pod.test/a');
    xhr.send('body');
    await settle();
    assert.equal(page.requests[0].hasBody, true);
    assert.equal(page.requests[0].bodyHash, undefined);
    assert.equal(typeof page.requests[1].bodyHash, 'string');
  });

  it('nip98 false: sent straight away and unsigned, with a notice', async () => {
    const page = await makePage({ state: { nip98: false, sidestr: false } });
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a');
    xhr.send();
    assert.equal(page.sends.length, 1);
    assert.equal(page.requests.length, 0);
    assert.deepEqual(page.notices.map((n) => n.targetOrigin), ['https://pod.test']);
  });
});

describe('restoring the native APIs', () => {
  it('podkey-nip98-disable un-patches fetch and XHR', async () => {
    const page = await makePage();
    page.bus.dispatchEvent(new CustomEvent('podkey-nip98-disable'));
    await page.fetch('https://pod.test/a');
    assert.equal(page.requests.length, 0);
    const xhr = page.xhr();
    xhr.open('GET', 'https://pod.test/a');
    xhr.send();
    assert.equal(page.sends.length, 1, 'synchronous native send again');
  });
});
