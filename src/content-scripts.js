/**
 * Registers Podkey's page scripts with chrome.scripting instead of a static
 * manifest entry, so a site the person has switched Podkey off for can be left
 * out with `excludeMatches` before any of its scripts run (#4). The service
 * worker calls syncContentScripts at install, at start-up and whenever the
 * disabled list changes.
 *
 *   podkey-bridge       isolated world: relays between the page and the worker
 *   podkey-interceptor  page world: NIP-98 fetch/XHR signing
 *   podkey-provider     page world: window.nostr
 *
 * The two page-world scripts replace the old <script src> injection and the
 * web_accessible_resources it needed, which let any site probe for Podkey.
 *
 * One more script is registered only while its setting is on (#48):
 *
 *   podkey-json-viewer  isolated world: shows a JSON or JSON-LD page readably
 *
 * It is the vendored viewer (vendor/json-viewer/) and one line that starts it.
 * With the setting off it is not registered, so its code is on no page.
 */

const SCRIPTS = [
  { id: 'podkey-bridge', js: ['src/injected.js'], world: 'ISOLATED' },
  { id: 'podkey-interceptor', js: ['src/nip98-interceptor.bundle.js'], world: 'MAIN' },
  { id: 'podkey-provider', js: ['src/nostr-provider.js'], world: 'MAIN' }
];

// Registered only while switched on; unregistered when switched off.
const OPTIONAL_SCRIPTS = {
  jsonViewer: {
    id: 'podkey-json-viewer',
    js: ['vendor/json-viewer/json-viewer.js', 'src/json-viewer-start.js'],
    world: 'ISOLATED'
  }
};

/**
 * Match patterns for the origins to leave out. A single invalid pattern makes
 * Chrome reject the whole call, which would leave Podkey on no site at all, so
 * anything that is not a plain http(s) origin (the opaque "null", junk) is
 * dropped here.
 */
function excludeMatchesFor (disabledOrigins) {
  const patterns = new Set();
  for (const origin of Array.isArray(disabledOrigins) ? disabledOrigins : []) {
    try {
      const url = new URL(origin);
      if ((url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin) {
        // Match patterns take no port, so a site is left out on every port.
        patterns.add(`${url.protocol}//${url.hostname}/*`);
      }
    } catch { /* not an origin */ }
  }
  return [...patterns].sort();
}

// Calls can overlap (install, start-up and a storage change together); chain
// them so a get-then-register never races into "Duplicate script ID".
let queue = Promise.resolve();

async function sync (disabledOrigins, options) {
  const scripting = globalThis.chrome?.scripting;
  if (!scripting?.registerContentScripts) return;
  try {
    await register(scripting, excludeMatchesFor(disabledOrigins), options);
  } catch (error) {
    // Chrome rejects the whole call over one pattern it dislikes, which would
    // leave Podkey on no site at all. Being on everywhere is the lesser fault:
    // the worker still refuses every request from a switched-off site.
    console.error('[Podkey] Could not leave out switched-off sites:', error);
    await register(scripting, [], options);
  }
}

async function register (scripting, excludeMatches, options) {
  const optional = Object.entries(OPTIONAL_SCRIPTS);
  const scripts = [...SCRIPTS, ...optional.filter(([name]) => options?.[name] === true).map(([, script]) => script)];
  const wanted = scripts.map((script) => ({
    ...script,
    matches: ['<all_urls>'],
    excludeMatches,
    runAt: 'document_start',
    allFrames: false,
    persistAcrossSessions: true
  }));
  const known = [...SCRIPTS.map((s) => s.id), ...optional.map(([, s]) => s.id)];
  const existing = await scripting.getRegisteredContentScripts({ ids: known });
  const have = new Set(existing.map((s) => s.id));
  const want = new Set(wanted.map((s) => s.id));
  const toUpdate = wanted.filter((s) => have.has(s.id));
  const toRegister = wanted.filter((s) => !have.has(s.id));
  const toRemove = [...have].filter((id) => !want.has(id));
  if (toRemove.length) await scripting.unregisterContentScripts({ ids: toRemove });
  if (toUpdate.length) await scripting.updateContentScripts(toUpdate);
  if (toRegister.length) await scripting.registerContentScripts(toRegister);
}

/**
 * Registers or updates the three scripts, leaving out `disabledOrigins`, and
 * registers or removes the optional ones to match `options`.
 * Idempotent. Does nothing where chrome.scripting is absent (tests).
 * @param {string[]} disabledOrigins origins such as "https://example.com"
 * @param {{ jsonViewer?: boolean }} [options] optional scripts to switch on
 * @returns {Promise<void>}
 */
export function syncContentScripts (disabledOrigins, options = {}) {
  const run = queue.then(() => sync(disabledOrigins, options));
  queue = run.catch(() => {});
  return run;
}
