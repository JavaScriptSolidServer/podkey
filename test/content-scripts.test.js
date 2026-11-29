/**
 * Tests for src/content-scripts.js: the dynamic registration that replaces the
 * static manifest content_scripts (#4). chrome.scripting is stubbed with an
 * in-memory registry that rejects duplicate ids and invalid match patterns the
 * way Chrome does.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { syncContentScripts } from '../src/content-scripts.js';

let registry;
let calls;

beforeEach(() => {
  registry = new Map();
  calls = [];
  globalThis.chrome = {
    scripting: {
      getRegisteredContentScripts: async ({ ids }) => {
        calls.push('get');
        await new Promise((r) => setTimeout(r, 1)); // widen any race
        return ids.filter((id) => registry.has(id)).map((id) => registry.get(id));
      },
      registerContentScripts: async (scripts) => {
        calls.push('register');
        for (const s of scripts) {
          if (registry.has(s.id)) throw new Error(`Duplicate script ID '${s.id}'`);
          for (const m of s.excludeMatches) if (!/^https?:\/\/[^/]+\/\*$/.test(m)) throw new Error(`Invalid match pattern ${m}`);
          registry.set(s.id, { ...s });
        }
      },
      updateContentScripts: async (scripts) => {
        calls.push('update');
        for (const s of scripts) {
          if (!registry.has(s.id)) throw new Error(`Nonexistent script ID '${s.id}'`);
          registry.set(s.id, { ...registry.get(s.id), ...s });
        }
      },
      unregisterContentScripts: async ({ ids }) => {
        calls.push('unregister');
        for (const id of ids) {
          if (!registry.has(id)) throw new Error(`Nonexistent script ID '${id}'`);
          registry.delete(id);
        }
      }
    }
  };
});

describe('syncContentScripts', () => {
  it('registers the bridge in the isolated world and the other two in the page world', async () => {
    await syncContentScripts([]);
    assert.deepEqual([...registry.keys()].sort(), ['podkey-bridge', 'podkey-interceptor', 'podkey-provider']);
    const by = (id) => registry.get(id);
    assert.equal(by('podkey-bridge').world, 'ISOLATED');
    assert.deepEqual(by('podkey-bridge').js, ['src/injected.js']);
    assert.equal(by('podkey-interceptor').world, 'MAIN');
    assert.deepEqual(by('podkey-interceptor').js, ['src/nip98-interceptor.bundle.js']);
    assert.equal(by('podkey-provider').world, 'MAIN');
    assert.deepEqual(by('podkey-provider').js, ['src/nostr-provider.js']);
    for (const s of registry.values()) {
      assert.deepEqual(s.matches, ['<all_urls>']);
      assert.equal(s.runAt, 'document_start');
      assert.equal(s.allFrames, false);
      assert.equal(s.persistAcrossSessions, true);
      assert.deepEqual(s.excludeMatches, []);
    }
  });

  it('is idempotent and updates excludeMatches in place', async () => {
    await syncContentScripts([]);
    await syncContentScripts(['https://off.test', 'http://localhost:3000']);
    assert.equal(registry.size, 3);
    assert.deepEqual(calls.filter((c) => c !== 'get'), ['register', 'update']);
    for (const s of registry.values()) {
      assert.deepEqual(s.excludeMatches, ['http://localhost/*', 'https://off.test/*'], 'match patterns take no port');
    }
    await syncContentScripts([]);
    for (const s of registry.values()) assert.deepEqual(s.excludeMatches, []);
  });

  it('drops anything that is not a plain http(s) origin, so one bad entry cannot reject the call', async () => {
    await syncContentScripts(['null', 'not a url', 'https://ok.test', 'https://ok.test/path', 'ftp://x.test', 'file://', 'https://ok.test', 42]);
    assert.deepEqual(registry.get('podkey-bridge').excludeMatches, ['https://ok.test/*']);
  });

  it('survives overlapping calls without a duplicate-id failure', async () => {
    await Promise.all([syncContentScripts([]), syncContentScripts(['https://a.test']), syncContentScripts(['https://b.test'])]);
    assert.equal(registry.size, 3);
    assert.deepEqual(registry.get('podkey-provider').excludeMatches, ['https://b.test/*'], 'the last call wins');
  });

  it('is a no-op where chrome.scripting is absent', async () => {
    globalThis.chrome = {};
    await syncContentScripts(['https://off.test']);
    delete globalThis.chrome;
    await syncContentScripts([]);
  });

  it('a failed call does not wedge later ones', async () => {
    const register = chrome.scripting.registerContentScripts;
    chrome.scripting.registerContentScripts = async () => { throw new Error('boom'); };
    await assert.rejects(syncContentScripts([]), /boom/);
    chrome.scripting.registerContentScripts = register;
    await syncContentScripts([]);
    assert.equal(registry.size, 3);
  });
});

describe('manifest', () => {
  const manifest = JSON.parse(readFileSync(new URL('../manifest.json', import.meta.url), 'utf8'));

  it('declares no static content scripts or web-accessible resources', () => {
    assert.equal('content_scripts' in manifest, false);
    assert.equal('web_accessible_resources' in manifest, false);
  });

  it('asks for what dynamic registration, idle lock and alarms need', () => {
    for (const p of ['storage', 'scripting', 'idle', 'alarms']) assert.ok(manifest.permissions.includes(p), p);
    assert.equal(manifest.minimum_chrome_version, '111');
  });
});

describe('syncContentScripts when Chrome rejects the patterns', () => {
  it('registers without exclusions, so Podkey is never left on no site', async () => {
    const calls = [];
    const saved = globalThis.chrome;
    globalThis.chrome = {
      scripting: {
        getRegisteredContentScripts: async () => [],
        updateContentScripts: async () => {},
        registerContentScripts: async (scripts) => {
          calls.push(scripts.map((s) => s.excludeMatches));
          if (scripts.some((s) => s.excludeMatches.length)) throw new Error('Invalid match pattern');
        }
      }
    };
    const error = console.error;
    console.error = () => {};
    try {
      await syncContentScripts(['https://off.test']);
    } finally {
      console.error = error;
      globalThis.chrome = saved;
    }
    assert.equal(calls.length, 2);
    assert.deepEqual(calls[1], [[], [], []]);
  });
});

describe('syncContentScripts: the optional JSON viewer (#48)', () => {
  const VIEWER = 'podkey-json-viewer';

  it('is not registered unless switched on', async () => {
    await syncContentScripts([]);
    assert.equal(registry.has(VIEWER), false);
    await syncContentScripts([], {});
    assert.equal(registry.has(VIEWER), false);
    await syncContentScripts([], { jsonViewer: false });
    assert.equal(registry.has(VIEWER), false);
    // only the boolean true switches it on
    await syncContentScripts([], { jsonViewer: 'yes' });
    assert.equal(registry.has(VIEWER), false);
    assert.equal(registry.size, 3);
  });

  it('is registered in the isolated world, viewer first and then the line that starts it', async () => {
    await syncContentScripts([], { jsonViewer: true });
    assert.equal(registry.size, 4);
    const viewer = registry.get(VIEWER);
    assert.equal(viewer.world, 'ISOLATED');
    assert.deepEqual(viewer.js, ['vendor/json-viewer/json-viewer.js', 'src/json-viewer-start.js']);
    assert.deepEqual(viewer.matches, ['<all_urls>']);
    assert.equal(viewer.runAt, 'document_start');
    assert.equal(viewer.allFrames, false);
  });

  it('is left out of a switched-off site like the other scripts', async () => {
    await syncContentScripts(['https://off.example'], { jsonViewer: true });
    assert.deepEqual(registry.get(VIEWER).excludeMatches, ['https://off.example/*']);
  });

  it('is unregistered when switched off again, and the three stay', async () => {
    await syncContentScripts([], { jsonViewer: true });
    assert.equal(registry.has(VIEWER), true);
    await syncContentScripts([], { jsonViewer: false });
    assert.equal(registry.has(VIEWER), false);
    assert.deepEqual([...registry.keys()].sort(), ['podkey-bridge', 'podkey-interceptor', 'podkey-provider']);
    assert.ok(calls.includes('unregister'));
  });

  it('survives overlapping calls that disagree: the last one wins', async () => {
    await Promise.all([
      syncContentScripts([], { jsonViewer: true }),
      syncContentScripts([], { jsonViewer: false }),
      syncContentScripts([], { jsonViewer: true })
    ]);
    assert.equal(registry.has(VIEWER), true);
    assert.equal(registry.size, 4);
  });

  it('stays registered when an invalid pattern forces the fall-back', async () => {
    const real = globalThis.chrome.scripting.updateContentScripts;
    let failed = false;
    globalThis.chrome.scripting.registerContentScripts = async (scripts) => {
      if (!failed && scripts.some((sc) => sc.excludeMatches.length)) { failed = true; throw new Error('Invalid match pattern'); }
      for (const sc of scripts) registry.set(sc.id, { ...sc });
    };
    globalThis.chrome.scripting.updateContentScripts = real;
    const quiet = console.error;
    console.error = () => {};
    try {
      await syncContentScripts(['https://off.example'], { jsonViewer: true });
    } finally {
      console.error = quiet;
    }
    assert.equal(registry.has(VIEWER), true);
    assert.deepEqual(registry.get(VIEWER).excludeMatches, []);
  });
});
