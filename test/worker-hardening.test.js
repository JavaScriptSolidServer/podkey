/**
 * Worker-side contract with the page bridge and the popup: PAGE_HELLO / PAGE_STATE,
 * per-site disable, message classes, the prompt limiter, the legacy plaintext key,
 * idle locking and event validation.
 *
 * Own stubs (tabs, idle, alarms, scripting, storage.onChanged) so the other worker
 * suites keep their minimal chrome.
 */

import { describe, it, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';

function makeArea (store, name) {
  const fire = (changes) => { for (const fn of listeners) fn(changes, name); };
  return {
    get: async (keys) => {
      const result = {};
      if (Array.isArray(keys)) keys.forEach((k) => { result[k] = store[k]; });
      else if (typeof keys === 'string') result[keys] = store[keys];
      else if (keys) Object.keys(keys).forEach((k) => { result[k] = store[k] ?? keys[k]; });
      else return { ...store };
      return result;
    },
    set: async (items) => {
      const changes = {};
      for (const [k, v] of Object.entries(items)) changes[k] = { oldValue: store[k], newValue: v };
      Object.assign(store, items);
      fire(changes);
    },
    remove: async (keys) => {
      const changes = {};
      for (const k of (Array.isArray(keys) ? keys : [keys])) { changes[k] = { oldValue: store[k] }; delete store[k]; }
      fire(changes);
    }
  };
}

const EXT_ID = 'podkey-hardening';
const stores = { local: {}, session: {} };
const listeners = new Set();
const captured = { onMessage: null, onIdle: null, onAlarm: null, onRemoved: null };
const windowsCreated = [];
const sent = [];
const alarms = new Map();
const scriptCalls = [];
const tabs = [];
let accessLevel = null;

global.chrome = {
  runtime: {
    id: EXT_ID,
    onInstalled: { addListener: () => {} },
    onMessage: { addListener: (fn) => { captured.onMessage = fn; } },
    lastError: null
  },
  windows: {
    create: (opts) => { windowsCreated.push(opts); return Promise.resolve({ id: windowsCreated.length }); },
    onRemoved: { addListener: (fn) => { captured.onRemoved = fn; } },
    remove: () => Promise.resolve()
  },
  storage: {
    local: Object.assign(makeArea(stores.local, 'local'), { setAccessLevel: async (o) => { accessLevel = o.accessLevel; } }),
    session: makeArea(stores.session, 'session'),
    onChanged: { addListener: (fn) => listeners.add(fn), removeListener: (fn) => listeners.delete(fn) }
  },
  tabs: {
    query: async () => tabs,
    sendMessage: async (tabId, message, options) => { sent.push({ tabId, message, options }); },
    onRemoved: { addListener: () => {} }
  },
  idle: { onStateChanged: { addListener: (fn) => { captured.onIdle = fn; } } },
  alarms: {
    create: (name, info) => { alarms.set(name, info); },
    clear: (name) => { alarms.delete(name); },
    onAlarm: { addListener: (fn) => { captured.onAlarm = fn; } }
  },
  scripting: {
    getRegisteredContentScripts: async () => [],
    registerContentScripts: async (s) => { scriptCalls.push(['register', s]); },
    updateContentScripts: async (s) => { scriptCalls.push(['update', s]); },
    unregisterContentScripts: async (f) => { scriptCalls.push(['unregister', f]); }
  }
};

await import('../src/background.js');
const { generateKeypair, getEventHash } = await import('../src/crypto.js');
const { storeKeypair, addTrustedOrigin, setAutoSign, isTrustedOrigin } = await import('../src/storage.js');
const { createVault } = await import('../src/vault.js');

const onMessage = captured.onMessage;
const pageSender = (origin, extra = {}) => ({ id: EXT_ID, origin, url: `${origin}/`, frameId: 0, tab: { id: 7 }, ...extra });
const UI = { id: EXT_ID, url: `chrome-extension://${EXT_ID}/popup/popup.html` };
const send = (message, sender) => new Promise((resolve) => { onMessage(message, sender, resolve); });
const tick = () => new Promise((resolve) => setImmediate(resolve));
const promptParams = (i) => new URL('https://x/' + windowsCreated[i].url).searchParams;
const answer = (i, approved, trust) => send({ type: 'APPROVE_SIGNING', requestId: promptParams(i).get('id'), approved, trust }, UI);
let siteCount = 0;
const site = () => `https://hardening-${++siteCount}.test`;
const GOOD = { kind: 1, created_at: 1700000000, tags: [['t', 'x']], content: 'hi' };

let keypair;
beforeEach(async () => {
  for (const k of Object.keys(stores.local)) delete stores.local[k];
  for (const k of Object.keys(stores.session)) delete stores.session[k];
  windowsCreated.length = 0;
  sent.length = 0;
  scriptCalls.length = 0;
  alarms.clear();
  tabs.length = 0;
  keypair = await generateKeypair();
  await storeKeypair(keypair.privateKey, keypair.publicKey);
});

describe('start-up', () => {
  it('limits chrome.storage.local to trusted contexts', () => {
    assert.equal(accessLevel, 'TRUSTED_CONTEXTS');
  });
});

describe('message classes are closed', () => {
  it('refuses a type that is in neither class, from a page and from the popup', async () => {
    assert.match((await send({ type: 'MADE_UP' }, pageSender(site()))).error, /Unknown message type/);
    assert.match((await send({ type: 'MADE_UP' }, UI)).error, /Unknown message type/);
    assert.match((await send(undefined, UI)).error, /Unknown message type/);
  });

  it('keeps the new popup messages away from pages', async () => {
    for (const type of ['SET_SITE_DISABLED', 'SET_SITE_TRUSTED', 'GET_SITE_STATE', 'VERIFY_PASSPHRASE', 'SEAL_LEGACY_KEY', 'APPROVAL_KEEPALIVE', 'APPROVE_SIGNING']) {
      assert.match((await send({ type, origin: 'https://a.test' }, pageSender(site()))).error, /not allowed from web content/, type);
    }
  });

  it('keeps page messages away from the popup', async () => {
    assert.match((await send({ type: 'GET_PUBLIC_KEY' }, UI)).error, /top-level page/);
  });

  it('APPROVE_SIGNING trusts the site only for an explicit trust: true', async () => {
    for (const [trust, expected] of [[undefined, false], ['yes', false], [1, false], [false, false], [true, true]]) {
      const origin = site();
      const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
      await tick();
      await answer(windowsCreated.length - 1, true, trust);
      assert.equal(await pending, keypair.publicKey);
      assert.equal(await isTrustedOrigin(origin), expected, `trust=${String(trust)}`);
    }
  });

  it('answers an approval keepalive while the prompt is open, and only then', async () => {
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    await tick();
    const id = promptParams(0).get('id');
    assert.deepEqual(await send({ type: 'APPROVAL_KEEPALIVE', requestId: id }, UI), { ok: true });
    await answer(0, false);
    await pending;
    assert.deepEqual(await send({ type: 'APPROVAL_KEEPALIVE', requestId: id }, UI), { ok: false });
  });
});

describe('PAGE_HELLO and PAGE_STATE', () => {
  it('says nip98 only to a trusted page with auto-sign on and the key unlocked', async () => {
    const origin = site();
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin)), { nip98: false, sidestr: false });
    await addTrustedOrigin(origin);
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin)), { nip98: false, sidestr: false }, 'auto-sign off');
    await setAutoSign(true);
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin)), { nip98: true, sidestr: false });
    delete stores.session.podkey_private_key;
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin)), { nip98: false, sidestr: false }, 'locked');
  });

  it('reports the sidechain setting, and false for a page Podkey cannot answer', async () => {
    stores.local.podkey_sidestr = { enabled: true, chains: {} };
    const origin = site();
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin)), { nip98: false, sidestr: true });
    assert.deepEqual(await send({ type: 'PAGE_HELLO' }, pageSender(origin, { frameId: 2 })), { nip98: false, sidestr: false });
  });

  it('pushes to the top frame of a tab when its answer changes, and only then', async () => {
    const origin = site();
    await addTrustedOrigin(origin);
    await setAutoSign(true);
    tabs.push({ id: 7, url: `${origin}/page` }, { id: 8, url: 'chrome://extensions/' });
    await send({ type: 'PAGE_HELLO' }, pageSender(origin));
    sent.length = 0;

    await send({ type: 'LOCK_VAULT' }, UI);
    assert.deepEqual(sent, [{ tabId: 7, message: { type: 'PAGE_STATE', origin, nip98: false, sidestr: false }, options: { frameId: 0 } }]);

    sent.length = 0;
    await send({ type: 'SET_SITE_TRUSTED', origin, trusted: true }, UI);
    assert.deepEqual(sent, [], 'nothing changed, nothing sent');

    await storeKeypair(keypair.privateKey, keypair.publicKey);
    await tick();
    assert.equal(sent.at(-1).message.nip98, true, 'unlocking is pushed');
  });

  it('never pushes to an untrusted page when the key locks or unlocks', async () => {
    const origin = site();
    await setAutoSign(true);
    tabs.push({ id: 7, url: `${origin}/` });
    await send({ type: 'PAGE_HELLO' }, pageSender(origin));
    sent.length = 0;
    await send({ type: 'LOCK_VAULT' }, UI);
    await storeKeypair(keypair.privateKey, keypair.publicKey);
    await setAutoSign(false);
    await tick();
    assert.deepEqual(sent, [], 'an untrusted page sees no event at all');
  });

  it('pushes when the person switches the page off', async () => {
    const origin = site();
    await addTrustedOrigin(origin);
    await setAutoSign(true);
    tabs.push({ id: 7, url: `${origin}/` });
    await send({ type: 'PAGE_HELLO' }, pageSender(origin));
    sent.length = 0;
    await send({ type: 'SET_SITE_DISABLED', origin, disabled: true }, UI);
    assert.equal(sent.at(-1).message.nip98, false);
  });
});

describe('per-site disable', () => {
  it('stores the list, tells the content-script registration, and reports the state', async () => {
    const origin = site();
    assert.deepEqual(await send({ type: 'GET_SITE_STATE', origin }, UI), { disabled: false, trusted: false });
    assert.deepEqual(await send({ type: 'SET_SITE_DISABLED', origin, disabled: true }, UI), { ok: true });
    assert.deepEqual(await send({ type: 'SET_SITE_TRUSTED', origin, trusted: true }, UI), { ok: true });
    assert.deepEqual(await send({ type: 'GET_SITE_STATE', origin }, UI), { disabled: true, trusted: true });
    assert.ok(stores.local.podkey_disabled_origins[origin].addedAt > 0);
    assert.ok(JSON.stringify(scriptCalls.at(-1)).includes(origin), 'the content scripts exclude the site');

    await send({ type: 'SET_SITE_DISABLED', origin, disabled: false }, UI);
    assert.deepEqual(stores.local.podkey_disabled_origins, {});
    assert.ok(!JSON.stringify(scriptCalls.at(-1)).includes(origin), 'and no longer once it is switched back on');
  });

  it('rejects an origin that is not a web address', async () => {
    assert.match((await send({ type: 'SET_SITE_DISABLED', origin: 'chrome://x', disabled: true }, UI)).error, /web address/);
    assert.match((await send({ type: 'GET_SITE_STATE', origin: 'nonsense' }, UI)).error, /web address/);
  });

  it('answers a disabled page exactly as it answers a sub-frame, for every page message', async () => {
    const origin = site();
    await addTrustedOrigin(origin);
    await setAutoSign(true);
    await send({ type: 'SET_SITE_DISABLED', origin, disabled: true }, UI);
    const messages = [
      { type: 'PAGE_HELLO' },
      { type: 'GET_PUBLIC_KEY' },
      { type: 'SIGN_EVENT', event: GOOD },
      { type: 'NIP44_ENCRYPT', pubkey: keypair.publicKey, plaintext: 'x' },
      { type: 'NIP44_DECRYPT', pubkey: keypair.publicKey, ciphertext: 'x' },
      { type: 'SIDESTR_SIGN_TRANSACTION', chain: 'c', tx: 't' },
      { type: 'CREATE_NIP98_AUTH_HEADER', url: 'https://inrupt.net/r', method: 'GET', hasBody: false },
      { type: 'NIP98_NOTICE', targetOrigin: 'https://inrupt.net' }
    ];
    for (const message of messages) {
      const disabled = await send(message, pageSender(origin));
      const subFrame = await send(message, pageSender(origin, { frameId: 3 }));
      assert.deepEqual(disabled, subFrame, message.type);
    }
    assert.equal(windowsCreated.length, 0, 'a disabled page opens nothing');
  });
});

describe('prompt limiter', () => {
  it('holds a second request from a site until the first prompt is answered', async () => {
    const origin = site();
    const first = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    const second = send({ type: 'SIGN_EVENT', event: GOOD }, pageSender(origin));
    await tick();
    assert.equal(windowsCreated.length, 1, 'one window for the site');
    await answer(0, true, true);
    assert.equal(await first, keypair.publicKey);
    const signed = await second;
    assert.equal(signed.pubkey, keypair.publicKey, 'trusted by the first answer, so the second needs no window');
    assert.equal(windowsCreated.length, 1);
  });

  it('keeps sites independent', async () => {
    send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    await tick();
    assert.equal(windowsCreated.length, 2);
  });

  it('answers no at once for 30 s after a no, whatever the request', async () => {
    const origin = site();
    const first = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    await tick();
    await answer(0, false);
    assert.match((await first).error, /denied/);
    assert.match((await send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin))).error, /denied/);
    assert.match((await send({ type: 'SIGN_EVENT', event: GOOD }, pageSender(origin))).error, /denied/);
    assert.match((await send({ type: 'NIP44_ENCRYPT', pubkey: keypair.publicKey, plaintext: 'x' }, pageSender(origin))).error, /denied/);
    assert.equal(windowsCreated.length, 1, 'no new window during the cool-down');
  });

  it('counts the sign-in prompt, and an unlock window, against the same limit', async () => {
    const origin = site();
    await setAutoSign(true);
    send({ type: 'NIP98_NOTICE', targetOrigin: 'https://inrupt.net' }, pageSender(origin));
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    await tick();
    assert.equal(windowsCreated.length, 1, 'the sign-in prompt is the only window');
    await answer(0, true, true);
    await tick();
    assert.equal(await pending, keypair.publicKey);
    assert.equal(windowsCreated.length, 1);

    // locked and trusted: only one unlock window however many requests wait
    delete stores.session.podkey_private_key;
    await createVault(keypair.privateKey, 'correct horse battery');
    const waiting = [
      send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin)),
      send({ type: 'SIGN_EVENT', event: GOOD }, pageSender(origin))
    ];
    await tick();
    assert.equal(windowsCreated.length, 2);
    assert.equal(windowsCreated[1].url, 'popup/popup.html');
    await storeKeypair(keypair.privateKey, keypair.publicKey); // the unlock lands
    const [publicKey, signed] = await Promise.all(waiting);
    assert.equal(publicKey, keypair.publicKey);
    assert.equal(signed.pubkey, keypair.publicKey);
  });

  it('asks about a Solid host the same whether the key is locked or unlocked', async () => {
    await setAutoSign(true);
    await createVault(keypair.privateKey, 'correct horse battery');
    delete stores.session.podkey_private_key;
    await send({ type: 'NIP98_NOTICE', targetOrigin: 'https://inrupt.net' }, pageSender(site()));
    await tick();
    assert.equal(windowsCreated.length, 1, 'locked: the window still opens, so the page learns nothing');
    await answer(0, false);
  });

  it('a lock that closes a prompt is not a no, so no cool-down follows', async () => {
    const origin = site();
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    await tick();
    await send({ type: 'LOCK_VAULT' }, UI);
    assert.match((await pending).error, /denied/);
    const again = send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    await tick();
    assert.equal(windowsCreated.length, 2, 'asked again straight away');
    await answer(1, false);
    await again;
  });
});

describe('consent comes before unlock, and the key after approval', () => {
  it('gives an untrusted page the same answer whether Podkey is locked or empty', async () => {
    const outcomes = [];
    for (const setup of [
      async () => { await createVault(keypair.privateKey, 'correct horse battery'); delete stores.session.podkey_private_key; },
      async () => { for (const k of Object.keys(stores.local)) delete stores.local[k]; delete stores.session.podkey_private_key; }
    ]) {
      await setup();
      windowsCreated.length = 0;
      const pending = send({ type: 'SIGN_EVENT', event: GOOD }, pageSender(site()));
      await tick();
      assert.equal(windowsCreated.length, 1);
      assert.equal(windowsCreated[0].url.startsWith('popup/approve.html'), true, 'the person is asked, not told to unlock');
      await answer(0, false);
      outcomes.push((await pending).error);

      await storeKeypair(keypair.privateKey, keypair.publicKey);
    }
    assert.equal(outcomes[0], outcomes[1]);
  });

  it('keeps that true for a page the person approved once: it is still untrusted', async () => {
    const outcomes = [];
    for (const setup of [
      async () => { await createVault(keypair.privateKey, 'correct horse battery'); delete stores.session.podkey_private_key; },
      async () => { for (const k of Object.keys(stores.local)) delete stores.local[k]; delete stores.session.podkey_private_key; }
    ]) {
      await setup();
      windowsCreated.length = 0;
      mock.timers.enable({ apis: ['setTimeout'] });
      try {
        const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
        await tick();
        await answer(0, true, false);
        await tick();
        mock.timers.tick(120001); // nobody unlocks in time
        outcomes.push((await pending).error);
      } finally {
        mock.timers.reset();
      }
      await storeKeypair(keypair.privateKey, keypair.publicKey);
    }
    assert.ok(outcomes[0]);
    assert.equal(outcomes[0], outcomes[1]);
  });

  it('opens no unlock window for an untrusted page that is refused', async () => {
    await createVault(keypair.privateKey, 'correct horse battery');
    delete stores.session.podkey_private_key;
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    await tick();
    await answer(0, false);
    await pending;
    assert.ok(windowsCreated.every((w) => w.url.startsWith('popup/approve.html')));
  });

  it('locking while the prompt is open stops the signature', async () => {
    const pending = send({ type: 'SIGN_EVENT', event: GOOD }, pageSender(site()));
    await tick();
    const id = promptParams(0).get('id');
    await send({ type: 'LOCK_VAULT' }, UI);
    // an answer that arrives late changes nothing
    await send({ type: 'APPROVE_SIGNING', requestId: id, approved: true, trust: true }, UI);
    assert.match((await pending).error, /denied signing/);
  });
});

describe('idle locking', () => {
  const autoLock = (on) => { stores.local.podkey_auto_lock = on; };

  it('is off unless switched on: the screen locking and a stale alarm leave the key alone', async () => {
    await send({ type: 'SET_SESSION_KEY', privateKey: keypair.privateKey }, UI);
    assert.equal(alarms.has('podkey-idle'), false, 'no timer is armed');
    captured.onIdle('locked');
    await tick();
    captured.onAlarm({ name: 'podkey-idle' });
    await tick();
    assert.ok(stores.session.podkey_private_key);
    const origin = site();
    await addTrustedOrigin(origin);
    await send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    assert.equal(alarms.has('podkey-idle'), false, 'using the key arms nothing');
  });

  it('treats only a stored true as on', async () => {
    autoLock('yes');
    captured.onIdle('locked');
    await tick();
    assert.ok(stores.session.podkey_private_key);
  });

  it('switched on, locks at once when the screen locks', async () => {
    autoLock(true);
    captured.onIdle('active');
    await tick();
    assert.ok(stores.session.podkey_private_key);
    captured.onIdle('locked');
    await tick();
    assert.equal(stores.session.podkey_private_key, undefined);
  });

  it('switched on, arms a 30 minute alarm on unlock and on each use of the key, and locks when it fires', async () => {
    autoLock(true);
    await send({ type: 'SET_SESSION_KEY', privateKey: keypair.privateKey }, UI);
    assert.deepEqual(alarms.get('podkey-idle'), { delayInMinutes: 30 });
    alarms.clear();
    const origin = site();
    await addTrustedOrigin(origin);
    await send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    assert.deepEqual(alarms.get('podkey-idle'), { delayInMinutes: 30 }, 'use restarts the timer');
    captured.onAlarm({ name: 'something-else' });
    await tick();
    assert.ok(stores.session.podkey_private_key, 'other alarms do nothing');
    captured.onAlarm({ name: 'podkey-idle' });
    await tick();
    assert.equal(stores.session.podkey_private_key, undefined);
  });

  it('switching it off stops the timer on the next use', async () => {
    autoLock(true);
    await send({ type: 'SET_SESSION_KEY', privateKey: keypair.privateKey }, UI);
    assert.ok(alarms.has('podkey-idle'));
    autoLock(false);
    const origin = site();
    await addTrustedOrigin(origin);
    await send({ type: 'GET_PUBLIC_KEY' }, pageSender(origin));
    assert.equal(alarms.has('podkey-idle'), false);
  });

  it('locking clears the timer and denies every open prompt', async () => {
    autoLock(true);
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    await tick();
    captured.onIdle('locked');
    assert.match((await pending).error, /denied/);
    assert.equal(alarms.has('podkey-idle'), false);
  });

  it('a lock from anywhere (the session key removed) denies open prompts', async () => {
    const pending = send({ type: 'GET_PUBLIC_KEY' }, pageSender(site()));
    await tick();
    await chrome.storage.session.remove(['podkey_private_key']);
    assert.match((await pending).error, /denied/);
  });
});

describe('page-supplied event fields', () => {
  const bad = [
    ['a string kind', { ...GOOD, kind: '1' }],
    ['a fractional kind', { ...GOOD, kind: 1.5 }],
    ['a negative kind', { ...GOOD, kind: -1 }],
    ['an array kind', { ...GOOD, kind: [1] }],
    ['a missing created_at', { kind: 1, tags: [], content: '' }],
    ['a string created_at', { ...GOOD, created_at: '1700000000' }],
    ['a fractional created_at', { ...GOOD, created_at: 1.5 }],
    ['tags that are not an array', { ...GOOD, tags: 'x' }],
    ['a tag that is not an array', { ...GOOD, tags: ['x'] }],
    ['a tag value that is not a string', { ...GOOD, tags: [['t', 5]] }],
    ['content that is not a string', { ...GOOD, content: 12 }],
    ['content that is null', { ...GOOD, content: null }],
    ['tags that are null', { ...GOOD, tags: null }],
    ['no event', undefined],
    ['an event that is a string', 'x']
  ];
  for (const [name, event] of bad) {
    it(`refuses ${name} before any prompt`, async () => {
      const res = await send({ type: 'SIGN_EVENT', event }, pageSender(site()));
      assert.match(res.error, /Invalid event/);
      assert.equal(windowsCreated.length, 0);
    });
  }

  it('defaults a missing tags and content to empty', async () => {
    const origin = site();
    await addTrustedOrigin(origin);
    const signed = await send({ type: 'SIGN_EVENT', event: { kind: 1, created_at: 1700000000 } }, pageSender(origin));
    assert.deepEqual([signed.tags, signed.content], [[], '']);
    assert.equal(signed.id, getEventHash(signed));
  });

  it('signs only the four fields, and the id matches what is returned', async () => {
    const origin = site();
    await addTrustedOrigin(origin);
    const signed = await send({ type: 'SIGN_EVENT', event: { ...GOOD, id: 'f'.repeat(64), pubkey: 'e'.repeat(64), extra: 'x' } }, pageSender(origin));
    assert.deepEqual(Object.keys(signed).sort(), ['content', 'created_at', 'id', 'kind', 'pubkey', 'sig', 'tags']);
    assert.equal(signed.pubkey, keypair.publicKey);
    assert.equal(signed.id, getEventHash(signed));
  });
});

describe('legacy plaintext key', () => {
  const PASS = 'correct horse battery';

  it('is reported in the status, locked or not, and by every state', async () => {
    assert.equal((await send({ type: 'GET_KEYPAIR_STATUS' }, UI)).legacyPlaintextKey, false);
    stores.local.podkey_private_key = keypair.privateKey;
    assert.equal((await send({ type: 'GET_KEYPAIR_STATUS' }, UI)).legacyPlaintextKey, true);
    delete stores.session.podkey_private_key;
    const none = await send({ type: 'GET_KEYPAIR_STATUS' }, UI);
    assert.deepEqual([none.state, none.legacyPlaintextKey], ['none', true]);
  });

  it('is dropped when the vault unlocks to the same key, and only then', async () => {
    stores.local.podkey_private_key = keypair.privateKey;
    await send({ type: 'IMPORT_KEYPAIR', privateKey: keypair.privateKey, passphrase: PASS }, UI);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'sealing a vault is not yet proof it opens');
    await send({ type: 'UNLOCK_VAULT', passphrase: PASS }, UI);
    assert.equal('podkey_private_key' in stores.local, false, 'the vault gave up this very key');

    const other = await generateKeypair();
    stores.local.podkey_private_key = other.privateKey;
    await send({ type: 'UNLOCK_VAULT', passphrase: PASS }, UI);
    assert.equal(stores.local.podkey_private_key, other.privateKey, 'a different key is left alone');
    delete stores.local.podkey_private_key;
  });

  it('survives generating, importing and unlocking until it is sealed', async () => {
    stores.local.podkey_private_key = keypair.privateKey;
    await send({ type: 'GENERATE_KEYPAIR', passphrase: PASS }, UI);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'generate keeps it');
    const other = await generateKeypair();
    await send({ type: 'IMPORT_KEYPAIR', privateKey: other.privateKey, passphrase: PASS }, UI);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'import keeps it');
    await send({ type: 'UNLOCK_VAULT', passphrase: PASS }, UI);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'unlock keeps it');
  });

  it('seals it, checks the vault reads back, then deletes the plaintext', async () => {
    delete stores.session.podkey_private_key;
    stores.local.podkey_private_key = keypair.privateKey;
    const status = await send({ type: 'SEAL_LEGACY_KEY', passphrase: PASS }, UI);
    assert.deepEqual([status.state, status.publicKey, status.legacyPlaintextKey], ['unlocked', keypair.publicKey, false]);
    assert.equal(stores.local.podkey_private_key, undefined);
    assert.ok(stores.local.podkey_vault, 'the vault is on disk');
    assert.deepEqual(await send({ type: 'VERIFY_PASSPHRASE', passphrase: PASS }, UI), { ok: true });
  });

  it('keeps the plaintext when the vault write fails or does not read back', async () => {
    delete stores.session.podkey_private_key;
    stores.local.podkey_private_key = keypair.privateKey;
    assert.match((await send({ type: 'SEAL_LEGACY_KEY', passphrase: 'short' }, UI)).error, /./);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'a rejected passphrase keeps it');

    const { set } = chrome.storage.local;
    chrome.storage.local.set = async (items) => { if (!('podkey_vault' in items)) await set(items); };
    try {
      assert.match((await send({ type: 'SEAL_LEGACY_KEY', passphrase: PASS }, UI)).error, /./);
    } finally {
      chrome.storage.local.set = set;
    }
    assert.equal(stores.local.podkey_private_key, keypair.privateKey, 'a vault that was never written keeps it');
  });

  it('never overwrites a different sealed key', async () => {
    const other = await generateKeypair();
    await createVault(other.privateKey, PASS);
    stores.local.podkey_private_key = keypair.privateKey;
    assert.match((await send({ type: 'SEAL_LEGACY_KEY', passphrase: PASS }, UI)).error, /different key/);
    assert.equal(stores.local.podkey_private_key, keypair.privateKey);
    assert.match((await send({ type: 'SEAL_LEGACY_KEY', passphrase: PASS }, pageSender(site()))).error, /not allowed/);
  });

  it('says so when there is nothing to seal', async () => {
    assert.match((await send({ type: 'SEAL_LEGACY_KEY', passphrase: PASS }, UI)).error, /no unsealed key/);
  });
});

describe('VERIFY_PASSPHRASE', () => {
  it('decrypts the vault: right passphrase ok, wrong or missing not', async () => {
    assert.deepEqual(await send({ type: 'VERIFY_PASSPHRASE', passphrase: 'correct horse battery' }, UI), { ok: false }, 'no vault');
    await createVault(keypair.privateKey, 'correct horse battery');
    assert.deepEqual(await send({ type: 'VERIFY_PASSPHRASE', passphrase: 'correct horse battery' }, UI), { ok: true });
    assert.deepEqual(await send({ type: 'VERIFY_PASSPHRASE', passphrase: 'wrong horse battery' }, UI), { ok: false });
    assert.deepEqual(await send({ type: 'VERIFY_PASSPHRASE' }, UI), { ok: false });
  });
});

describe('approve window (checked as text: nothing here runs in a browser)', () => {
  const read = async (f) => (await import('node:fs/promises')).readFile(new URL(`../popup/${f}`, import.meta.url), 'utf8');

  it('always sends trust, true only when the person ticked it', async () => {
    const js = await read('approve.js');
    assert.match(js, /trust: approved && trust === true/);
  });

  it('pings the worker every 20 seconds while open', async () => {
    const js = await read('approve.js');
    assert.match(js, /KEEPALIVE_MS = 20_000/);
    assert.match(js, /type: 'APPROVAL_KEEPALIVE', requestId/);
  });

  it('wraps a long origin in full instead of scrolling inside a fixed badge', async () => {
    const css = await read('approve.css');
    const badge = css.slice(css.indexOf('.origin-badge {'), css.indexOf('}', css.indexOf('.origin-badge {')));
    assert.doesNotMatch(badge, /max-height|overflow-y|overflow:\s*(auto|scroll)/);
    assert.match(badge, /overflow-wrap: anywhere/);
  });
});
