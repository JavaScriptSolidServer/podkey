/**
 * Stand-in for lane A's src/content-scripts.js (the lead takes lane A's version at merge).
 * Keeps the registered content scripts in step with the sites switched off.
 */

const SCRIPTS = [
  { id: 'podkey-bridge', js: ['src/injected.js'], world: 'ISOLATED' },
  { id: 'podkey-interceptor', js: ['src/nip98-interceptor.js'], world: 'MAIN' },
  { id: 'podkey-provider', js: ['src/nostr-provider.js'], world: 'MAIN' }
];

/**
 * Register (or update) the three page scripts, excluding the disabled sites.
 * Idempotent; a no-op where chrome.scripting is absent.
 * @param {string[]} disabledOrigins
 * @returns {Promise<void>}
 */
export async function syncContentScripts (disabledOrigins) {
  const scripting = chrome.scripting;
  if (!scripting?.registerContentScripts) return;
  const excludeMatches = disabledOrigins.map((origin) => `${origin}/*`);
  const known = new Set((await scripting.getRegisteredContentScripts()).map((s) => s.id));
  const scripts = SCRIPTS.map((s) => ({
    ...s, matches: ['<all_urls>'], excludeMatches, runAt: 'document_start', allFrames: false, persistAcrossSessions: true
  }));
  const fresh = scripts.filter((s) => !known.has(s.id));
  const existing = scripts.filter((s) => known.has(s.id));
  if (existing.length) await scripting.updateContentScripts(existing);
  if (fresh.length) await scripting.registerContentScripts(fresh);
}
