/**
 * Tests for NIP-98 auth-header minting in the background service worker:
 *   - token freshness: per-token random nonce -> distinct event id even for the
 *     same (url, method) within the same second (no replayable duplicate)
 *   - exact-origin Solid auto-trust matching (the fix for substring trust)
 *   - body-hash `payload` tag inclusion for losslessly-crossing body types
 *
 * createNip98AuthHeader is module-private, so it is exercised the way the
 * content script reaches it: via the CREATE_NIP98_AUTH_HEADER message. The
 * returned `Nostr <base64>` header is decoded back into the signed event.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

function makeArea (store) {
  return {
    get: async (keys) => {
      const result = {};
      if (Array.isArray(keys)) keys.forEach((k) => { result[k] = store[k]; });
      else if (keys) Object.keys(keys).forEach((k) => { result[k] = store[k] ?? keys[k]; });
      else return { ...store };
      return result;
    },
    set: async (items) => { Object.assign(store, items); },
    remove: async (keys) => { (Array.isArray(keys) ? keys : [keys]).forEach((k) => delete store[k]); }
  };
}

const stores = { local: {}, session: {} };
const captured = { onMessage: null, onInstalled: null };
const windowsCreated = [];

global.chrome = {
  runtime: {
    id: 'podkey-test',
    onInstalled: { addListener: (fn) => { captured.onInstalled = fn; } },
    onMessage: { addListener: (fn) => { captured.onMessage = fn; } },
    lastError: null
  },
  windows: { create: (opts) => { windowsCreated.push(opts); return Promise.resolve({ id: 1 }); } },
  storage: { local: makeArea(stores.local), session: makeArea(stores.session) }
};

await import('../src/background.js');
const { generateKeypair } = await import('../src/crypto.js');
const { storeKeypair, setAutoSign, addTrustedOrigin, isTrustedOrigin } = await import('../src/storage.js');

const onMessage = captured.onMessage;
// A token is made for the page Chrome says is asking. APP is an app the person
// has approved, asking from its top frame.
const pageSender = (origin) => ({ id: 'podkey-test', origin, url: `${origin}/`, frameId: 0 });
const APP = 'https://app.test';
const EXT_UI_SENDER = { id: 'podkey-test', url: 'chrome-extension://podkey-test/popup/approve.html' };
const send = (message, sender = pageSender(APP)) => new Promise((resolve) => { onMessage(message, sender, resolve); });
const tick = () => new Promise((resolve) => setImmediate(resolve));
const promptFor = (i) => new URL('https://x/' + windowsCreated[i].url).searchParams;
const answer = (i, approved, trust = true) => onMessage({ type: 'APPROVE_SIGNING', requestId: promptFor(i).get('id'), approved, trust }, EXT_UI_SENDER, () => {});

/** Decode a `Nostr <base64>` header back into the signed event object. */
function decodeHeader (answer) {
  const header = answer?.token;
  assert.equal(typeof header, 'string', 'expected a {token} answer');
  assert.match(header, /^Nostr /, 'NIP-98 header must use the "Nostr " scheme');
  return JSON.parse(Buffer.from(header.slice('Nostr '.length), 'base64').toString('utf8'));
}

const tagValue = (event, name) => {
  const t = event.tags.find((tag) => tag[0] === name);
  return t ? t[1] : undefined;
};

let keypair;
beforeEach(async () => {
  for (const k of Object.keys(stores.local)) delete stores.local[k];
  for (const k of Object.keys(stores.session)) delete stores.session[k];
  keypair = await generateKeypair();
  await storeKeypair(keypair.privateKey, keypair.publicKey);
  await setAutoSign(true);
  await addTrustedOrigin(APP);
  windowsCreated.length = 0;
});

describe('NIP-98 token freshness (per-token nonce)', () => {
  it('mints a kind-27235 event with u, method and a 16-byte nonce tag', async () => {
    await addTrustedOrigin('https://pod.test');
    const event = decodeHeader(await send({
      type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/resource', method: 'PUT'
    }));
    assert.equal(event.kind, 27235);
    assert.equal(event.content, '');
    assert.equal(tagValue(event, 'u'), 'https://pod.test/resource');
    assert.equal(tagValue(event, 'method'), 'PUT');
    const nonce = tagValue(event, 'nonce');
    assert.ok(nonce, 'a nonce tag is required for freshness');
    assert.match(nonce, /^[0-9a-f]{32}$/, 'nonce must be 16 random bytes (32 hex chars)');
  });

  it('two tokens for the same (url, method) have distinct ids and nonces', async () => {
    await addTrustedOrigin('https://pod.test');
    const a = decodeHeader(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/x', method: 'GET' }));
    const b = decodeHeader(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/x', method: 'GET' }));

    // created_at has 1s resolution; back-to-back calls usually share it. The
    // nonce is what must differ so the event id (and thus the token) cannot be
    // replayed.
    assert.notEqual(tagValue(a, 'nonce'), tagValue(b, 'nonce'), 'nonces must differ');
    assert.notEqual(a.id, b.id, 'event ids must differ -> no replayable duplicate');
    assert.notEqual(a.sig, b.sig, 'signatures must differ');
  });

  it('each minted event is self-consistent (id binds u/method/nonce)', async () => {
    await addTrustedOrigin('https://pod.test');
    const { verifySignature, getEventHash } = await import('../src/crypto.js');
    const event = decodeHeader(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/y', method: 'POST' }));
    assert.equal(event.id, getEventHash(event), 'id must be the NIP-01 hash of the event');
    assert.equal(await verifySignature(event), true, 'signature must verify against the pubkey');
    assert.equal(event.pubkey, keypair.publicKey);
  });
});

describe('NIP-98 payload body-hash tag', () => {
  it('asks for the body hash, then adds it as a payload tag', async () => {
    await addTrustedOrigin('https://pod.test');
    // the page hashes the body and asks again once the worker has said it needs the hash
    const body = '{"hello":"world"}';
    const first = await send({
      type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'POST', hasBody: true
    });
    assert.deepEqual(first, { needHash: true });
    const expected = createHash('sha256').update(body, 'utf8').digest('hex');
    const event = decodeHeader(await send({
      type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'POST', hasBody: true, bodyHash: expected
    }));
    assert.equal(tagValue(event, 'payload'), expected);
  });

  it('prefers a page-computed bodyHash over re-hashing the body', async () => {
    await addTrustedOrigin('https://pod.test');
    // The page context (nip98-interceptor) sends only the hash; background must
    // use it verbatim and not require the raw body.
    const bodyHash = createHash('sha256').update('precomputed', 'utf8').digest('hex');
    const event = decodeHeader(await send({
      type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'POST', bodyHash
    }));
    assert.equal(tagValue(event, 'payload'), bodyHash);
  });

  it('never answers needHash for a request the worker would not sign', async () => {
    const hasBody = true;
    assert.equal(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://example.com/r', method: 'POST', hasBody }), null);
    assert.equal(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'POST', hasBody }, pageSender('https://stranger.test')), null);
    await setAutoSign(false);
    await addTrustedOrigin('https://pod.test');
    assert.equal(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'POST', hasBody }), null);
  });

  it('omits the payload tag when there is no body', async () => {
    await addTrustedOrigin('https://pod.test');
    const event = decodeHeader(await send({
      type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'GET', hasBody: false
    }));
    assert.equal(tagValue(event, 'payload'), undefined);
  });
});

describe('well-known Solid hosts: exact-host matching', () => {
  it('signs in to a well-known Solid host without trusting it', async () => {
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net/profile/card', method: 'GET' });
    assert.equal(typeof header.token, 'string', 'inrupt.net is signed in to');
    assert.equal(decodeHeader(header).kind, 27235);
    assert.equal(await isTrustedOrigin('https://inrupt.net'), false, 'being signed in to is not trust');
  });

  it('does NOT trust a lookalike suffix host (inrupt.net.evil.com)', async () => {
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net.evil.com/steal', method: 'GET' });
    assert.equal(header, null, 'a substring-only match must not be auto-trusted');
    assert.equal(await isTrustedOrigin('https://inrupt.net.evil.com'), false);
  });

  it('does NOT trust an attacker prefix host (evil-inrupt.net)', async () => {
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://evilinrupt.net/x', method: 'GET' });
    assert.equal(header, null);
  });

  it('signs in to a subdomain of a well-known Solid host, again without trusting it', async () => {
    // isLikelySolidServer accepts host === trusted || host.endsWith('.'+trusted)
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://alice.solidcommunity.net/profile', method: 'GET' });
    assert.equal(decodeHeader(header).kind, 27235);
    assert.equal(await isTrustedOrigin('https://alice.solidcommunity.net'), false);
  });

  it('does NOT auto-trust a non-Solid origin', async () => {
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://example.com/api', method: 'GET' });
    assert.equal(header, null, 'unknown origins require an explicit prompt, not silent NIP-98');
    assert.equal(await isTrustedOrigin('https://example.com'), false);
  });

  it('host matching is case-insensitive on the registrable host (URL-normalized)', async () => {
    // The URL parser lowercases the host, so INRUPT.NET resolves to inrupt.net.
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://INRUPT.NET/x', method: 'GET' });
    assert.equal(typeof header.token, 'string');
  });

  it('binds the u tag to the exact requested URL', async () => {
    const event = decodeHeader(await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net/a/b?q=1', method: 'GET' }));
    assert.equal(tagValue(event, 'u'), 'https://inrupt.net/a/b?q=1');
  });
});

describe('NIP-98 auto-trust gating', () => {
  it('returns null for a trusted origin when autoSign is OFF', async () => {
    await addTrustedOrigin('https://pod.test');
    await setAutoSign(false);
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://pod.test/r', method: 'GET' });
    assert.equal(header, null, 'autoSign off must suppress silent NIP-98');
  });

  it('does NOT auto-trust a Solid host when autoSign is OFF', async () => {
    await setAutoSign(false);
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net/r', method: 'GET' });
    assert.equal(header, null);
    assert.equal(await isTrustedOrigin('https://inrupt.net'), false, 'no auto-trust without autoSign');
  });

  it('returns null when no keypair exists', async () => {
    for (const k of Object.keys(stores.session)) delete stores.session[k];
    for (const k of Object.keys(stores.local)) delete stores.local[k];
    const header = await send({ type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net/r', method: 'GET' });
    assert.equal(header, null, 'no key -> no header (never throws to the page)');
  });
});

describe('a token is made only for a page the person trusts', () => {
  const POD = 'https://pod.test';
  const ask = (sender, extra = {}) => send({ type: 'CREATE_NIP98_AUTH_HEADER', url: `${POD}/r`, method: 'GET', ...extra }, sender);

  beforeEach(async () => { await addTrustedOrigin(POD); });

  const notice = (sender, targetOrigin) => send({ type: 'NIP98_NOTICE', targetOrigin }, sender);

  it('gives an untrusted page no token and never prompts for a request', async () => {
    const evil = pageSender('https://evil-one.test');
    assert.equal(await ask(evil), null);
    assert.equal(await ask(evil, { url: 'https://inrupt.net/r' }), null);
    await tick();
    assert.equal(windowsCreated.length, 0, 'asking to sign opens nothing: only a notice can');
  });

  it('a notice about a server the person trusts, but is not well known, opens no prompt', async () => {
    // a prompt here would tell the page the person uses that server
    const evil = pageSender('https://evil-two.test');
    assert.equal(await notice(evil, POD), null);
    assert.equal(await notice(evil, 'https://example.com'), null);
    assert.equal(await notice(evil, 'not a url'), null);
    assert.equal(await notice(evil, undefined), null);
    await tick();
    assert.equal(windowsCreated.length, 0);
  });

  it('a notice about a well-known Solid host asks the person once, in neutral words', async () => {
    const evil = pageSender('https://evil-three.test');
    await notice(evil, 'https://inrupt.net');
    await notice(evil, 'https://alice.solidcommunity.net');
    await tick();
    assert.equal(windowsCreated.length, 1, 'one prompt per asking site');
    assert.equal(promptFor(0).get('origin'), 'https://evil-three.test');
    assert.doesNotMatch(promptFor(0).get('action'), /pod\.test|inrupt/, 'the page does not word the prompt');
    assert.equal(promptFor(0).get('once'), '0', 'no single request is left to approve once');
  });

  it('a notice from a trusted page, or with auto-sign off, asks nothing', async () => {
    await notice(pageSender(APP), 'https://inrupt.net');
    await setAutoSign(false);
    await notice(pageSender('https://evil-four.test'), 'https://inrupt.net');
    await tick();
    assert.equal(windowsCreated.length, 0);
  });

  it('a no is not asked again; a yes covers later requests', async () => {
    const denied = pageSender('https://evil-five.test');
    await notice(denied, 'https://inrupt.net');
    await tick();
    answer(0, false);
    await tick();
    await notice(denied, 'https://inrupt.net');
    await tick();
    assert.equal(windowsCreated.length, 1);
    assert.equal(await isTrustedOrigin('https://evil-five.test'), false);

    const approved = pageSender('https://new-app.test');
    await notice(approved, 'https://inrupt.net');
    assert.equal(await ask(approved), null, 'no token before the answer');
    await tick();
    answer(1, true);
    await tick();
    assert.equal(decodeHeader(await ask(approved)).kind, 27235);
  });

  it('ignores an origin written into the message, and refuses sub-frames and opaque origins', async () => {
    assert.equal(await ask(pageSender('https://evil-four.test'), { origin: APP }), null);
    assert.equal(await ask({ origin: APP, url: `${APP}/`, frameId: 2 }), null);
    assert.equal(await ask({ origin: 'null', url: `${APP}/`, frameId: 0 }), null);
    assert.equal(await ask({ url: `${APP}/`, frameId: 0 }), null, 'a URL is not an origin');
    assert.equal(await ask({}), null);
  });

  it('answers a trusted page while it is being prerendered', async () => {
    const header = await ask({ origin: APP, url: `${APP}/`, frameId: 7, documentLifecycle: 'prerender' });
    assert.equal(decodeHeader(header).kind, 27235);
  });

  it('refuses an untrusted page after the same storage reads, whatever the server', async () => {
    const evil = pageSender('https://evil-six.test');
    const reads = async (url) => {
      let count = 0;
      const { local, session } = chrome.storage;
      const counted = (area) => ({ ...area, get: (keys) => { count++; return area.get(keys); } });
      chrome.storage.local = counted(local);
      chrome.storage.session = counted(session);
      try { assert.equal(await ask(evil, { url }), null); } finally { Object.assign(chrome.storage, { local, session }); }
      return count;
    };
    const first = await reads(`${POD}/r`);
    assert.equal(await reads(`${POD}/r`), first, 'trusted server, already asked');
    assert.equal(await reads('https://inrupt.net/r'), first, 'Solid host');
    assert.equal(await reads('https://example.com/r'), first, 'server Podkey does not sign in to');
  });

  it('clears Solid hosts from Trusted sites once, on install or update', async () => {
    await addTrustedOrigin('https://alice.solidcommunity.net');
    await addTrustedOrigin('https://inrupt.net');
    await captured.onInstalled({ reason: 'update' });
    assert.equal(await isTrustedOrigin('https://alice.solidcommunity.net'), false);
    assert.equal(await isTrustedOrigin('https://inrupt.net'), false);
    assert.equal(await isTrustedOrigin(APP), true, 'other approvals are kept');

    await addTrustedOrigin('https://inrupt.net');
    await captured.onInstalled({ reason: 'update' });
    assert.equal(await isTrustedOrigin('https://inrupt.net'), true, 'an approval given afterwards is kept');
  });

  it('a signed-in-to Solid host gains no use of the key', async () => {
    assert.equal(typeof (await ask(undefined, { url: 'https://alice.solidcommunity.net/r' })).token, 'string');
    const pending = send({ type: 'SIGN_EVENT', origin: 'https://alice.solidcommunity.net', event: { kind: 1, created_at: 1, tags: [], content: 'x' } }, pageSender('https://alice.solidcommunity.net'));
    await tick();
    assert.equal(windowsCreated.length, 1, 'the Solid host still has to ask');
    answer(0, false);
    assert.match((await pending).error, /denied/i);
  });

  it('writes the method as the browser sends it, and signs only http(s) URLs', async () => {
    assert.equal(tagValue(decodeHeader(await ask(undefined, { method: 'put' })), 'method'), 'PUT');
    assert.equal(tagValue(decodeHeader(await ask(undefined, { method: 'patch' })), 'method'), 'patch');
    assert.equal(await ask(undefined, { method: undefined }), null);
    assert.equal(await ask(undefined, { url: 'ftp://pod.test/r' }), null);
  });

  it('drops a body hash that is not a SHA-256 hex digest', async () => {
    const event = decodeHeader(await ask(undefined, { method: 'POST', bodyHash: 'not-a-hash' }));
    assert.equal(tagValue(event, 'payload'), undefined);
    assert.deepEqual(await ask(undefined, { method: 'POST', hasBody: true, bodyHash: 'not-a-hash' }), { needHash: true });
  });
});
