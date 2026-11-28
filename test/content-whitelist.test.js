/**
 * Tests for the content-script message-type whitelist (injected.js,
 * security/whitelist-message-types #19).
 *
 * The content script bridges page CustomEvents to chrome.runtime. It must:
 *   - forward ONLY the four NIP-07 message types, rejecting anything else with
 *     "Unknown request type" and never calling sendMessage for it
 *   - forward ONLY known-safe fields per type (no arbitrary page-supplied props
 *     reach the background), always appending the real page origin
 *
 * injected.js runs at import time against the DOM and chrome.runtime, so the
 * test mounts minimal window/document/chrome and then drives it via the
 * podkey-request / podkey-response CustomEvents the provider uses. The same
 * file covers the rest of the bridge: PAGE_HELLO / PAGE_STATE, the two-phase
 * NIP-98 relay and the notice. The bridge no longer injects scripts or reads
 * chrome.storage; the worker registers it and pushes state.
 */

import { describe, it, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

const ORIGIN = 'https://app.test';
const bus = new EventTarget();
const forwarded = [];
const attributes = {};
let pushState; // the PAGE_STATE listener the bridge registered
let helloSeen = false;
let hello; // what the worker answers PAGE_HELLO with

before(async () => {
  global.window = {
    addEventListener: (...a) => bus.addEventListener(...a),
    removeEventListener: (...a) => bus.removeEventListener(...a),
    dispatchEvent: (e) => bus.dispatchEvent(e),
    location: { origin: ORIGIN }
  };
  global.document = {
    documentElement: { setAttribute: (k, v) => { attributes[k] = v; } }
  };
  hello = { nip98: true, sidestr: false };
  global.chrome = {
    // no storage and no scripting: the bridge must not need either
    runtime: {
      id: 'ext-id',
      onMessage: { addListener: (fn) => { pushState = fn; } },
      sendMessage: async (message) => {
        forwarded.push(message);
        if (message.type === 'PAGE_HELLO') { helloSeen = true; return hello; }
        if (message.type === 'NIP98_NOTICE') return undefined;
        if (message.type === 'CREATE_NIP98_AUTH_HEADER') return nip98Answer(message);
        if (message.type === 'GET_PUBLIC_KEY') return 'a'.repeat(64);
        if (message.type === 'SIGN_EVENT') return { ...message.event, id: 'i'.repeat(64), sig: 's'.repeat(128) };
        if (message.type === 'SIDESTR_SIGN_TRANSACTION' && message.tx === 'refuse') return { error: 'Input is not your coin', code: 'not-yours' };
        return 'OK';
      },
      lastError: null
    }
  };
  await import('../src/injected.js');
});

beforeEach(() => { forwarded.length = 0; });

let seq = 0;
let nip98Answer = () => null;
/** Dispatch a podkey-nip98-request and resolve with the matching response detail. */
function nip98 (detail) {
  const id = `n-${++seq}`;
  return new Promise((resolve) => {
    const handler = (e) => {
      if (e.detail.id !== id) return;
      bus.removeEventListener('podkey-nip98-response', handler);
      resolve(e.detail);
    };
    bus.addEventListener('podkey-nip98-response', handler);
    bus.dispatchEvent(new CustomEvent('podkey-nip98-request', { detail: { id, ...detail } }));
  });
}
const tick = () => new Promise((r) => setTimeout(r, 5));

/** Dispatch a podkey-request and resolve with the matching podkey-response. */
function request (detail) {
  const id = `req-${++seq}`;
  return new Promise((resolve) => {
    const handler = (e) => {
      if (e.detail.id !== id) return;
      bus.removeEventListener('podkey-response', handler);
      resolve(e.detail);
    };
    bus.addEventListener('podkey-response', handler);
    bus.dispatchEvent(new CustomEvent('podkey-request', { detail: { id, ...detail } }));
  });
}

describe('content-script whitelist', () => {
  it('forwards GET_PUBLIC_KEY and returns the result', async () => {
    const res = await request({ type: 'GET_PUBLIC_KEY' });
    assert.equal(res.result, 'a'.repeat(64));
    assert.equal(forwarded.length, 1);
    assert.equal(forwarded[0].type, 'GET_PUBLIC_KEY');
  });

  it('forwards SIGN_EVENT, NIP44_ENCRYPT and NIP44_DECRYPT', async () => {
    await request({ type: 'SIGN_EVENT', event: { kind: 1, created_at: 1, tags: [], content: 'x' } });
    await request({ type: 'NIP44_ENCRYPT', pubkey: 'f'.repeat(64), plaintext: 'hi' });
    await request({ type: 'NIP44_DECRYPT', pubkey: 'f'.repeat(64), ciphertext: 'BASE64' });
    assert.deepEqual(forwarded.map((m) => m.type), ['SIGN_EVENT', 'NIP44_ENCRYPT', 'NIP44_DECRYPT']);
  });

  it('rejects an unknown type and never forwards it', async () => {
    const res = await request({ type: 'EXPORT_PRIVATE_KEY' });
    assert.deepEqual(res, { id: res.id, error: 'Unknown request type' });
    assert.equal(forwarded.length, 0, 'an unknown type must not reach the background');
  });

  it('rejects NIP-98 header type on the NIP-07 channel (separate channel only)', async () => {
    // CREATE_NIP98_AUTH_HEADER is intentionally not in the NIP-07 whitelist;
    // it has its own podkey-nip98-request channel.
    const res = await request({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://x/', method: 'GET' });
    assert.equal(res.error, 'Unknown request type');
    assert.equal(forwarded.length, 0);
  });

  it('forwards no origin: the background takes it from Chrome, not the message', async () => {
    await request({ type: 'GET_PUBLIC_KEY' });
    assert.equal('origin' in forwarded[0], false);
  });
});

describe('content-script field stripping (only safe fields forwarded)', () => {
  it('SIGN_EVENT forwards only { event, type } — drops injected extras', async () => {
    await request({
      type: 'SIGN_EVENT',
      event: { kind: 1, created_at: 1, tags: [], content: 'x' },
      privateKey: 'attacker-supplied', // must NOT be forwarded
      origin: 'https://spoofed.evil' // must NOT be forwarded
    });
    const msg = forwarded[0];
    assert.deepEqual(Object.keys(msg).sort(), ['event', 'type']);
    assert.equal('privateKey' in msg, false);
  });

  it('NIP44_ENCRYPT forwards only pubkey + plaintext (field is "pubkey", not "peer")', async () => {
    await request({
      type: 'NIP44_ENCRYPT', pubkey: 'f'.repeat(64), plaintext: 'secret',
      peer: 'should-be-dropped', extra: 'nope'
    });
    const msg = forwarded[0];
    assert.deepEqual(Object.keys(msg).sort(), ['plaintext', 'pubkey', 'type']);
    assert.equal(msg.pubkey, 'f'.repeat(64));
    assert.equal(msg.plaintext, 'secret');
    assert.equal('peer' in msg, false);
    assert.equal('extra' in msg, false);
  });

  it('NIP44_DECRYPT forwards only pubkey + ciphertext', async () => {
    await request({ type: 'NIP44_DECRYPT', pubkey: 'f'.repeat(64), ciphertext: 'BASE64', junk: 1 });
    const msg = forwarded[0];
    assert.deepEqual(Object.keys(msg).sort(), ['ciphertext', 'pubkey', 'type']);
    assert.equal('junk' in msg, false);
  });

  it('coerces NIP44 fields to strings', async () => {
    await request({ type: 'NIP44_ENCRYPT', pubkey: 123, plaintext: 456 });
    const msg = forwarded[0];
    assert.equal(typeof msg.pubkey, 'string');
    assert.equal(typeof msg.plaintext, 'string');
  });

  it('SIDESTR_SIGN_TRANSACTION forwards only chain + tx (as strings)', async () => {
    await request({ type: 'SIDESTR_SIGN_TRANSACTION', chain: 'sidestr:dreamlab', tx: '0200', digests: ['aa'], pub: 'x' });
    const msg = forwarded[0];
    assert.deepEqual(Object.keys(msg).sort(), ['chain', 'tx', 'type']);
    assert.equal(msg.chain, 'sidestr:dreamlab');
    assert.equal(msg.tx, '0200');
    await request({ type: 'SIDESTR_SIGN_TRANSACTION', chain: { evil: 1 }, tx: 7 });
    assert.equal(forwarded[1].chain, '');
    assert.equal(forwarded[1].tx, '');
  });

  it('passes a refusal code back to the page', async () => {
    const res = await request({ type: 'SIDESTR_SIGN_TRANSACTION', chain: 'sidestr:dreamlab', tx: 'refuse' });
    assert.equal(res.error, 'Input is not your coin');
    assert.equal(res.code, 'not-yours');
  });

  it('never forwards the spend window\'s own message types from a page', async () => {
    for (const type of ['SIDESTR_REQUEST', 'SIDESTR_SIGN_DIGESTS', 'SIDESTR_DONE', 'SIDESTR_KEEPALIVE']) {
      const res = await request({ type, digests: ['00'.repeat(32)] });
      assert.equal(res.error, 'Unknown request type');
    }
    assert.equal(forwarded.length, 0);
  });
});

describe('bridge: state', () => {
  it('sent PAGE_HELLO on load and mirrored the answer to the page', async () => {
    // the import ran before beforeEach cleared `forwarded`; the effects remain
    assert.equal(helloSeen, true);
    assert.equal(attributes['data-podkey-sidestr'], 'off');
  });

  it('PAGE_STATE from the extension sets the attribute and re-dispatches podkey-state', async () => {
    const seen = [];
    bus.addEventListener('podkey-state', (e) => seen.push(e.detail));
    pushState({ type: 'PAGE_STATE', origin: ORIGIN, nip98: false, sidestr: true }, { id: 'ext-id' });
    assert.equal(attributes['data-podkey-sidestr'], 'on');
    assert.deepEqual({ ...seen[0] }, { nip98: false, sidestr: true });
  });

  it('ignores PAGE_STATE addressed to another site', () => {
    const seen = [];
    bus.addEventListener('podkey-state', (e) => seen.push(e.detail));
    pushState({ type: 'PAGE_STATE', origin: 'https://elsewhere.test', nip98: true, sidestr: true }, { id: 'ext-id' });
    pushState({ type: 'PAGE_STATE', nip98: true, sidestr: true }, { id: 'ext-id' });
    assert.equal(seen.length, 0);
  });

  it('ignores PAGE_STATE from any other sender, and malformed pushes', () => {
    const seen = [];
    bus.addEventListener('podkey-state', (e) => seen.push(e.detail));
    pushState({ type: 'PAGE_STATE', origin: ORIGIN, nip98: true, sidestr: true }, { id: 'other-ext' });
    pushState({ type: 'PAGE_STATE', origin: ORIGIN, nip98: 'yes', sidestr: true }, { id: 'ext-id' });
    pushState({ type: 'SOMETHING_ELSE', nip98: true, sidestr: true }, { id: 'ext-id' });
    assert.equal(seen.length, 0);
  });
});

describe('bridge: NIP-98 relay (two phases)', () => {
  it('forwards url, method and hasBody; no bodyHash in phase one', async () => {
    nip98Answer = () => ({ needHash: true });
    const res = await nip98({ url: 'https://pod.test/r', method: 'PUT', hasBody: true });
    assert.deepEqual({ ...res.result }, { needHash: true });
    assert.deepEqual(forwarded[0], { type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'PUT', hasBody: true });
  });

  it('forwards a well-formed bodyHash and returns the token object', async () => {
    nip98Answer = () => ({ token: 'Nostr abc' });
    const hash = 'ab'.repeat(32);
    const res = await nip98({ url: 'https://pod.test/r', method: 'PUT', hasBody: true, bodyHash: hash });
    assert.deepEqual({ ...res.result }, { token: 'Nostr abc' });
    assert.equal(forwarded[0].bodyHash, hash);
  });

  it('drops a malformed bodyHash and treats a non-true hasBody as false', async () => {
    nip98Answer = () => null;
    await nip98({ url: 'https://pod.test/r', method: 'GET', hasBody: 'yes', bodyHash: 'not-hex' });
    assert.equal(forwarded[0].hasBody, false);
    assert.equal('bodyHash' in forwarded[0], false);
  });

  it('refuses a request whose url or method is not a string, without asking the worker', async () => {
    const res = await nip98({ url: { evil: 1 }, method: 'GET' });
    assert.equal(res.result, null);
    assert.equal(forwarded.length, 0);
  });

  it('passes on only the three documented answers', async () => {
    nip98Answer = () => ({ token: 'Nostr x', extra: 'leak', privateKey: 'k' });
    assert.deepEqual({ ...(await nip98({ url: 'https://p.test/', method: 'GET' })).result }, { token: 'Nostr x' });
    nip98Answer = () => ({ error: 'boom' });
    assert.equal((await nip98({ url: 'https://p.test/', method: 'GET' })).result, null);
    nip98Answer = () => 'Nostr bare-string';
    assert.equal((await nip98({ url: 'https://p.test/', method: 'GET' })).result, null);
  });
});

describe('bridge: NIP-98 notice', () => {
  const notice = async (targetOrigin) => {
    bus.dispatchEvent(new CustomEvent('podkey-nip98-notice', { detail: { targetOrigin } }));
    await tick();
  };

  it('relays a valid origin to the worker as NIP98_NOTICE', async () => {
    await notice('https://pod.test');
    assert.deepEqual(forwarded, [{ type: 'NIP98_NOTICE', targetOrigin: 'https://pod.test' }]);
  });

  it('drops anything that is not an origin', async () => {
    await notice('https://pod.test/path');
    await notice('not a url');
    await notice(undefined);
    assert.equal(forwarded.length, 0);
  });
});
