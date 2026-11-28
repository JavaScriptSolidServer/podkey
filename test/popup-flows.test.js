import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  changeSite,
  describeSite,
  finishDerivedIdentity,
  loadSiteState,
  readLegacyKey,
  sealLegacy,
  storeWrappedPasskey,
  unlockForExport
} from '../popup/popup-helpers.js';

const KEY = 'ab'.repeat(32);

function memoryStorage (initial = {}) {
  const data = { ...initial };
  return {
    data,
    async get (keys) { return Object.fromEntries(keys.filter(k => k in data).map(k => [k, data[k]])); },
    async set (obj) { Object.assign(data, obj); },
    async remove (keys) { for (const k of keys) delete data[k]; }
  };
}

describe('finishDerivedIdentity rolls back on every failure path', () => {
  const pending = { privateKey: KEY, config: { v: 1, mode: 'derived' } };

  it('keeps the config when the worker accepts the key', async () => {
    const storage = memoryStorage();
    const status = await finishDerivedIdentity(pending, { send: async () => ({ exists: true }), storage, configKey: 'cfg' });
    assert.deepEqual(status, { exists: true });
    assert.deepEqual(storage.data.cfg, pending.config);
  });

  it('removes the config when the worker answers with an error', async () => {
    const storage = memoryStorage();
    await assert.rejects(finishDerivedIdentity(pending, { send: async () => ({ error: 'no' }), storage, configKey: 'cfg' }), /no/);
    assert.equal('cfg' in storage.data, false);
  });

  it('removes the config when the message rejects', async () => {
    const storage = memoryStorage();
    await assert.rejects(finishDerivedIdentity(pending, {
      send: async () => { throw new Error('worker asleep'); }, storage, configKey: 'cfg'
    }), /worker asleep/);
    assert.equal('cfg' in storage.data, false);
  });

  it('removes the config when the worker returns nothing', async () => {
    const storage = memoryStorage();
    await assert.rejects(finishDerivedIdentity(pending, { send: async () => undefined, storage, configKey: 'cfg' }));
    assert.equal('cfg' in storage.data, false);
  });
});

describe('storeWrappedPasskey', () => {
  const passkey = { credentialId: 'id', transports: ['usb'], prfOutput: new Uint8Array(32), prfSalt: new Uint8Array(32) };
  const encode = () => 'salt';

  it('stores the config only after the wrap opens again', async () => {
    const storage = memoryStorage();
    await storeWrappedPasskey(KEY, passkey, { storage, configKey: 'cfg', wrap: async () => 'w', unwrap: async () => KEY, encode });
    assert.equal(storage.data.cfg.mode, 'wrapped');
    assert.equal(storage.data.cfg.wrapped, 'w');
  });

  it('writes nothing and keeps an earlier passkey when the wrap does not verify', async () => {
    const storage = memoryStorage({ cfg: { old: true } });
    await assert.rejects(
      storeWrappedPasskey(KEY, passkey, { storage, configKey: 'cfg', wrap: async () => 'w', unwrap: async () => 'other', encode }),
      /did not verify/
    );
    assert.deepEqual(storage.data.cfg, { old: true });
  });

  it('writes nothing when unwrapping throws', async () => {
    const storage = memoryStorage();
    await assert.rejects(storeWrappedPasskey(KEY, passkey, {
      storage, configKey: 'cfg', wrap: async () => 'w', unwrap: async () => { throw new Error('bad'); }, encode
    }));
    assert.equal('cfg' in storage.data, false);
  });
});

describe('unlockForExport', () => {
  it('reveals nothing unless VERIFY_PASSPHRASE says ok', async () => {
    let read = false;
    const deps = { send: async () => ({ ok: false }), readSessionKey: async () => { read = true; return KEY; } };
    await assert.rejects(unlockForExport('wrong passphrase', deps), /Incorrect passphrase/);
    assert.equal(read, false);
  });

  it('treats a missing or malformed answer as a refusal', async () => {
    for (const answer of [undefined, {}, { ok: 'yes' }, { error: 'x' }]) {
      await assert.rejects(unlockForExport('pass', { send: async () => answer, readSessionKey: async () => KEY }));
    }
  });

  it('sends the passphrase and returns the session key once verified', async () => {
    const sent = [];
    const key = await unlockForExport('right one', {
      send: async (m) => { sent.push(m); return { ok: true }; }, readSessionKey: async () => KEY
    });
    assert.equal(key, KEY);
    assert.deepEqual(sent, [{ type: 'VERIFY_PASSPHRASE', passphrase: 'right one' }]);
  });

  it('refuses an empty passphrase without asking the worker', async () => {
    await assert.rejects(unlockForExport('', { send: async () => assert.fail('must not send'), readSessionKey: async () => KEY }));
  });
});

describe('legacy plaintext key', () => {
  it('sealLegacy applies the new-passphrase rule before sending', async () => {
    const send = async () => assert.fail('must not send');
    await assert.rejects(sealLegacy('😀😀😀😀', '😀😀😀😀', { send }), /at least 8/);
    await assert.rejects(sealLegacy('long enough', 'different one', { send }), /do not match/);
  });

  it('sealLegacy sends SEAL_LEGACY_KEY and returns the status', async () => {
    const sent = [];
    const status = await sealLegacy('long enough', 'long enough', {
      send: async (m) => { sent.push(m); return { exists: true, state: 'unlocked' }; }
    });
    assert.equal(status.state, 'unlocked');
    assert.deepEqual(sent, [{ type: 'SEAL_LEGACY_KEY', passphrase: 'long enough' }]);
  });

  it('sealLegacy surfaces a worker error', async () => {
    await assert.rejects(sealLegacy('long enough', 'long enough', { send: async () => ({ error: 'read-back failed' }) }), /read-back failed/);
  });

  it('readLegacyKey returns only a well-formed key', async () => {
    assert.equal(await readLegacyKey(memoryStorage({ podkey_private_key: KEY })), KEY);
    assert.equal(await readLegacyKey(memoryStorage({ podkey_private_key: 'nope' })), null);
    assert.equal(await readLegacyKey(memoryStorage()), null);
  });
});

describe('per-site controls', () => {
  it('describes trusted, untrusted and disabled sites', () => {
    assert.deepEqual(describeSite({ trusted: false, disabled: false }),
      { trusted: false, disabled: false, stateText: 'Not trusted', showTrust: true, showRevoke: false });
    assert.equal(describeSite({ trusted: true, disabled: false }).showRevoke, true);
    const off = describeSite({ trusted: false, disabled: true });
    assert.equal(off.showTrust, false);
    assert.equal(off.stateText, 'Off on this site');
    assert.equal(describeSite(undefined).stateText, 'Not trusted');
  });

  it('reads state with GET_SITE_STATE', async () => {
    const sent = [];
    const model = await loadSiteState('https://a.example', { send: async (m) => { sent.push(m); return { trusted: true, disabled: false }; } });
    assert.deepEqual(sent, [{ type: 'GET_SITE_STATE', origin: 'https://a.example' }]);
    assert.equal(model.trusted, true);
  });

  it('maps each action to its worker message', async () => {
    const sent = [];
    const send = async (m) => { sent.push(m); return { ok: true }; };
    for (const action of ['trust', 'revoke', 'disable', 'enable']) await changeSite(action, 'https://a.example', { send });
    assert.deepEqual(sent, [
      { type: 'SET_SITE_TRUSTED', origin: 'https://a.example', trusted: true },
      { type: 'SET_SITE_TRUSTED', origin: 'https://a.example', trusted: false },
      { type: 'SET_SITE_DISABLED', origin: 'https://a.example', disabled: true },
      { type: 'SET_SITE_DISABLED', origin: 'https://a.example', disabled: false }
    ]);
  });

  it('throws when the worker does not confirm', async () => {
    await assert.rejects(changeSite('trust', 'https://a.example', { send: async () => ({}) }));
    await assert.rejects(changeSite('bogus', 'https://a.example', { send: async () => ({ ok: true }) }), /Unknown site action/);
  });
});
