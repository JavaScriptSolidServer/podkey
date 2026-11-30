/**
 * Tests for the bundled JSON / JSON-LD viewer (#48): the vendored file matches
 * its pin, the line that starts it does only that, the setting is off unless
 * switched on, and the manifest gained nothing for it.
 */

import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFileSync(join(root, file), 'utf8');
const VIEWER = 'vendor/json-viewer/json-viewer.js';

describe('vendor/json-viewer', () => {
  const { pins } = JSON.parse(read('vendor/json-viewer/PINS.json'));

  it('is pinned to one repository and a full commit', () => {
    assert.equal(pins.length, 1);
    assert.equal(pins[0].repo, 'https://github.com/solid-panes/json');
    assert.match(pins[0].commit, /^[0-9a-f]{40}$/);
    assert.deepEqual(Object.keys(pins[0].files), ['json-viewer.js']);
  });

  it('holds exactly the pinned files, byte for byte', () => {
    assert.deepEqual(readdirSync(join(root, 'vendor/json-viewer')).sort(), ['PINS.json', 'json-viewer.js']);
    const hash = createHash('sha256').update(readFileSync(join(root, VIEWER))).digest('hex');
    assert.equal(hash, pins[0].files['json-viewer.js']);
  });

  it('carries a licence Podkey can ship', () => {
    assert.match(read(VIEWER).slice(0, 200), /SPDX-License-Identifier: AGPL-3\.0-or-later/);
  });

  it('uses no extension API, loads no other file and leaves fetch alone', () => {
    const src = read(VIEWER);
    for (const banned of [/\bchrome\s*\./, /\bbrowser\s*\.\s*(runtime|storage|tabs|scripting)/, /\bimport\s*\(/, /globalThis\.fetch\s*=/, /\bwindow\.fetch\s*=/, /XMLHttpRequest/, /\beval\s*\(/, /new\s+Function\s*\(/, /importScripts/]) {
      assert.equal(banned.test(src), false, `the viewer must not contain ${banned}`);
    }
  });

  it('does nothing until started with enabled: true, and defines one name', () => {
    const sandbox = { console };
    sandbox.globalThis = sandbox;
    const before = Object.keys(sandbox);
    vm.runInNewContext(read(VIEWER), sandbox); // no document, no location: it must not touch them yet
    assert.deepEqual(Object.keys(sandbox).filter((k) => !before.includes(k)), ['SolidJsonViewer']);
    assert.equal(typeof sandbox.SolidJsonViewer.start, 'function');
    assert.equal(typeof sandbox.SolidJsonViewer.version, 'string');
    assert.equal(sandbox.SolidJsonViewer.start(), false);
    assert.equal(sandbox.SolidJsonViewer.start({}), false);
    assert.equal(sandbox.SolidJsonViewer.start({ enabled: false }), false);
    assert.equal(sandbox.SolidJsonViewer.start({ enabled: 'true' }), false);
  });
});

describe('src/json-viewer-start.js', () => {
  const src = read('src/json-viewer-start.js');

  it('starts the viewer, enabled, and nothing else', () => {
    const calls = [];
    const sandbox = { SolidJsonViewer: { start: (o) => { calls.push(o); return true; } } };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(src, sandbox);
    assert.equal(JSON.stringify(calls), JSON.stringify([{ enabled: true, solidosLink: true }])); // made in another context, so compared as text
  });

  it('does not throw where the viewer is absent', () => {
    const sandbox = {};
    sandbox.globalThis = sandbox;
    assert.doesNotThrow(() => vm.runInNewContext(src, sandbox));
  });

  it('touches neither the extension API nor the bridge', () => {
    const code = src.replace(/\/\*[\s\S]*?\*\//g, '');
    assert.equal(/chrome|browser|runtime|storage|addEventListener|dispatchEvent|podkey-/.test(code), false);
  });
});

describe('the "View JSON pages" setting', () => {
  let store;
  beforeEach(() => {
    store = {};
    globalThis.chrome = {
      storage: {
        local: {
          get: async (keys) => Object.fromEntries(keys.filter((k) => k in store).map((k) => [k, store[k]])),
          set: async (values) => { Object.assign(store, values); }
        }
      }
    };
  });

  it('is off unless switched on, and only true counts as on', async () => {
    const { getJsonViewer, setJsonViewer } = await import('../src/storage.js');
    assert.equal(await getJsonViewer(), false);
    await setJsonViewer(true);
    assert.equal(store.podkey_json_viewer, true);
    assert.equal(await getJsonViewer(), true);
    await setJsonViewer('yes');
    assert.equal(await getJsonViewer(), false);
    store.podkey_json_viewer = 1;
    assert.equal(await getJsonViewer(), false);
  });
});

describe('the manifest', () => {
  const manifest = JSON.parse(read('manifest.json'));

  it('gained no permission, static script or web-accessible resource for the viewer', () => {
    assert.deepEqual(manifest.permissions.slice().sort(), ['alarms', 'idle', 'scripting', 'storage']);
    assert.equal(manifest.content_scripts, undefined);
    assert.equal(manifest.web_accessible_resources, undefined);
  });
});
