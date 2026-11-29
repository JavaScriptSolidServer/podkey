/**
 * Podkey - Background Service Worker
 * Coordinates key management, signing, and Solid auto-auth
 */

import { generateKeypair, signEvent, getPublicKey, signSighashes } from './crypto.js';
import { createSpends } from './sidestr/spends.js';
import {
  getConversationKey,
  encrypt as nip44Encrypt,
  decrypt as nip44Decrypt
} from './nip44.js';
import {
  storeKeypair,
  getKeypair,
  hasKeypair,
  getStoredPublicKey,
  clearSessionKey,
  isTrustedOrigin,
  addTrustedOrigin,
  removeTrustedOrigin,
  getTrustedOrigins,
  getAutoSign,
  getJsonViewer,
  getDisabledOrigins,
  setOriginDisabled,
  hasLegacyPlaintextKey,
  getLegacyPlaintextKey,
  removeLegacyPlaintextKey
} from './storage.js';
import { syncContentScripts } from './content-scripts.js';
import { load as loadSidestrSettings } from './sidestr/settings.js';
import { createVault, unlockVault, hasVault, wipeVault } from './vault.js';
import { normalizeSecretKeyToHex } from './keyformat.js';
import { buildEventPreviewPayload } from './event-preview.js';
import { bytesToHex } from '@noble/hashes/utils';

// Set DEBUG=true to emit verbose diagnostics. Off by default so the extension
// never logs public keys, DIDs, NIP-98 events, or Authorization headers.
const DEBUG = false;

if (DEBUG) console.log('[Podkey] Background service worker started');

/**
 * Keep the toolbar icon badge and tooltip in sync with lock state so the user
 * can see at a glance whether Podkey is unlocked or locked.
 */
async function updateActionBadge () {
  if (!chrome.action?.setBadgeText) return;
  try {
    if (await hasKeypair()) {
      await chrome.action.setBadgeText({ text: '' });
      await chrome.action.setTitle?.({ title: 'Podkey — Unlocked' });
      return;
    }
    const { podkey_passkey: passkey } = await chrome.storage.local.get(['podkey_passkey']);
    if ((await hasVault()) || passkey) {
      await chrome.action.setBadgeBackgroundColor?.({ color: '#475569' });
      await chrome.action.setBadgeText({ text: 'LOCK' });
      await chrome.action.setTitle?.({ title: 'Podkey — Locked (click to unlock)' });
      return;
    }
    await chrome.action.setBadgeText({ text: '' });
    await chrome.action.setTitle?.({ title: 'Podkey — Set up your key' });
  } catch {
    // Non-fatal: badge updates must never interrupt signing or key operations.
  }
}

// Keep the vault and passkey records out of content scripts: the default access
// level lets them read chrome.storage.local. Re-applied on every start because
// the setting does not outlive the worker. (Guarded: absent in older Chrome and in tests.)
try {
  chrome.storage?.local?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })?.catch?.(() => {});
} catch {
  // Non-fatal: the records stay protected by the vault's encryption.
}

// Auto-lock is the user's choice (Settings → Auto-lock) and is off unless they turn it
// on: the key then stays unlocked until the browser closes or they lock it by hand.
// Switched on, Podkey locks when the screen locks and after IDLE_MINUTES without the
// key being used.
const AUTO_LOCK_KEY = 'podkey_auto_lock';
const IDLE_ALARM = 'podkey-idle';
const IDLE_MINUTES = 30;

async function autoLockOn () {
  try {
    return (await chrome.storage.local.get([AUTO_LOCK_KEY]))[AUTO_LOCK_KEY] === true;
  } catch {
    return false;
  }
}

async function armIdleTimer () {
  if (!(await autoLockOn())) return disarmIdleTimer();
  try { chrome.alarms?.create?.(IDLE_ALARM, { delayInMinutes: IDLE_MINUTES }); } catch { /* best effort */ }
}

function disarmIdleTimer () {
  try { chrome.alarms?.clear?.(IDLE_ALARM); } catch { /* best effort */ }
}

/** The key, for use: reading it counts as use, which restarts the inactivity timer. */
async function useKeypair () {
  const keypair = await getKeypair();
  if (keypair) await armIdleTimer();
  return keypair;
}

// Register the content scripts again with the sites that are switched off excluded.
async function syncScripts () {
  try {
    const [disabled, jsonViewer] = await Promise.all([getDisabledOrigins(), getJsonViewer()]);
    await syncContentScripts(Object.keys(disabled), { jsonViewer });
  } catch (e) {
    console.error('[Podkey] Could not update content scripts:', e);
  }
}

// Initialize extension
chrome.runtime.onInstalled.addListener(async () => {
  console.log('[Podkey] Extension installed');

  const keyExists = await hasKeypair();
  if (!keyExists) {
    console.log('[Podkey] No keypair found - user will need to generate or import one');
  } else {
    console.log('[Podkey] Keypair already exists');
  }

  await syncScripts();
  await clearSolidHostTrust();
  await updateActionBadge();
});

chrome.runtime.onStartup?.addListener(() => { updateActionBadge(); });
// On every worker start, not only install and browser start: re-enabling the
// extension fires neither, and without its scripts Podkey is on no site.
syncScripts();
chrome.storage?.onChanged?.addListener((changes, area) => {
  if ((area === 'session' && 'podkey_private_key' in changes) ||
      (area === 'local' && ('podkey_vault' in changes || 'podkey_passkey' in changes))) {
    updateActionBadge();
  }
  // however the key goes (lock, idle, another window), a prompt open for it is a no
  if (area === 'session' && 'podkey_private_key' in changes && !changes.podkey_private_key.newValue) {
    disarmIdleTimer();
    denyAllPending();
  }
  if (area === 'local' && ('podkey_disabled_origins' in changes || 'podkey_json_viewer' in changes)) syncScripts();
  // switching auto-lock on starts the timer for a key that is already unlocked; off stops it
  if (area === 'local' && AUTO_LOCK_KEY in changes) {
    getKeypair().then((kp) => (kp ? armIdleTimer() : disarmIdleTimer())).catch(() => {});
  }
  if ((area === 'session' && 'podkey_private_key' in changes) ||
      (area === 'local' && ['podkey_trusted_origins', 'podkey_auto_sign', 'podkey_disabled_origins', 'podkey_sidestr', 'podkey_sidestr_signers']
        .some((k) => k in changes))) {
    pushPageStates();
  }
});
updateActionBadge();

// With auto-lock on: lock the moment the screen locks, and after 30 minutes without the
// key being used. The setting is read when the event fires, so an alarm left over from
// before it was switched off does nothing.
const lockIfAutoLock = async () => { if (await autoLockOn()) await lockNow(); };
chrome.idle?.onStateChanged?.addListener((state) => { if (state === 'locked') lockIfAutoLock(); });
chrome.alarms?.onAlarm?.addListener((alarm) => { if (alarm.name === IDLE_ALARM) lockIfAutoLock(); });
chrome.tabs?.onRemoved?.addListener((tabId) => { pageStates.delete(tabId); });

// Up to 0.0.11, signing in to a well-known Solid host also added it to Trusted
// sites, which let pages on that host use the key. Those entries cannot be told
// from ones the person approved, so they are all removed, once; a site the
// person does use simply asks again.
const SOLID_TRUST_CLEARED = 'podkey_solid_trust_cleared';
async function clearSolidHostTrust () {
  const { [SOLID_TRUST_CLEARED]: done } = await chrome.storage.local.get([SOLID_TRUST_CLEARED]);
  if (done) return;
  for (const origin of Object.keys(await getTrustedOrigins())) {
    if (isLikelySolidServer(origin)) await removeTrustedOrigin(origin);
  }
  await chrome.storage.local.set({ [SOLID_TRUST_CLEARED]: true });
}

// Pending signing approval entries: requestId -> { resolve, windowId, origin }
const pendingApprovals = new Map();

// Handle messages from content scripts and popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(result => {
      // Never log `result`: it may be a public key, signed event, or
      // Authorization header (token). Log only the message type under DEBUG.
      if (DEBUG) console.log('[Podkey] Message handled:', message?.type);
      sendResponse(result);
    })
    .catch(error => {
      // A refused spend is an answer, not a fault: only log the unexpected.
      if (!error?.code) console.error('[Podkey] Error handling message:', message?.type, error);
      sendResponse({ error: error.message, ...(typeof error?.code === 'string' ? { code: error.code } : {}) });
    });

  return true; // Async response
});

// Every message type is one of two classes, and a type in neither is refused.
//
// Extension UI: key-material, settings and approval messages, only ever sent
// by our own pages (the action popup, the approve and spend windows, the
// passkey ceremony window). The content-script allowlist in injected.js already
// keeps pages away from these, but that guarantee lives in one Set in another
// file, so they are refused here too unless the sender is one of our own pages.
//
// The discriminator is the sender's extension origin, NOT sender.tab: the
// ceremony window is a real browser tab, so a sender.tab check would wrongly
// reject the very passkey flow these types exist for. A content script instead
// reports the web page's URL/origin, so a chrome-extension://<own-id> prefix
// cleanly separates trusted extension UI from page-injected content.
const EXTENSION_UI_TYPES = new Set([
  'GENERATE_KEYPAIR',
  'IMPORT_KEYPAIR',
  'UNLOCK_VAULT',
  'LOCK_VAULT',
  'SET_SESSION_KEY',
  'GET_KEYPAIR_STATUS',
  'VERIFY_PASSPHRASE',
  'SEAL_LEGACY_KEY',
  'SET_SITE_DISABLED',
  'SET_SITE_TRUSTED',
  'GET_SITE_STATE',
  // the approve window's side of a prompt
  'APPROVE_SIGNING',
  'APPROVAL_KEEPALIVE',
  // the sidestr spend window's side of a spend (src/sidestr/spends.js)
  'SIDESTR_REQUEST',
  'SIDESTR_SIGN_DIGESTS',
  'SIDESTR_DONE',
  'SIDESTR_KEEPALIVE'
]);

function isExtensionUiSender (sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  const ownOrigin = `chrome-extension://${chrome.runtime.id}`;
  // Extension pages report a chrome-extension URL/origin for our own id; a
  // content script reports the host page's URL even though sender.id matches.
  const from = sender.url || sender.origin || '';
  return from.startsWith(ownOrigin);
}

// What a page may ask for through the content script. Each is answered for the
// page Chrome says sent it.
const PAGE_TYPES = new Set([
  'PAGE_HELLO',
  'GET_PUBLIC_KEY',
  'SIGN_EVENT',
  'NIP44_ENCRYPT',
  'NIP44_DECRYPT',
  'SIDESTR_SIGN_TRANSACTION',
  'CREATE_NIP98_AUTH_HEADER',
  'NIP98_NOTICE'
]);

// The page behind a request is the one Chrome reports for the sending frame,
// never anything written into the message. Top frame and http(s) only: the
// opaque "null" origin is shared by every sandboxed and file page. A page being
// prerendered is a top-level page whose frame Chrome has not numbered 0 yet.
function senderOrigin (sender) {
  if (!sender) return null;
  if (sender.frameId !== 0 && sender.documentLifecycle !== 'prerender') return null;
  return /^https?:\/\//.test(sender.origin || '') ? sender.origin : null;
}

// A page the person has switched Podkey off for is answered exactly as a page
// Podkey cannot answer (a sub-frame, an opaque origin): no origin at all.
async function pageOrigin (sender) {
  const origin = senderOrigin(sender);
  if (!origin) return null;
  return Object.hasOwn(await getDisabledOrigins(), origin) ? null : origin;
}

async function handleMessage (message, sender) {
  const type = message?.type;

  if (DEBUG) console.log('[Podkey] Message received:', type);

  const isPage = PAGE_TYPES.has(type);
  if (!isPage && !EXTENSION_UI_TYPES.has(type)) {
    throw new Error(`Unknown message type: ${type}`);
  }
  if (!isPage && !isExtensionUiSender(sender)) {
    throw new Error(`${type} is not allowed from web content`);
  }

  const origin = isPage ? await pageOrigin(sender) : null;
  // The NIP-98 messages answer an unanswerable page with nothing rather than an error.
  if (isPage && !origin && !NIP98_TYPES.has(type) && type !== 'PAGE_HELLO') {
    throw new Error('Podkey only answers the top-level page of an http(s) site');
  }

  switch (type) {
    case 'PAGE_HELLO':
      return await handlePageHello(origin, sender);

    case 'GET_PUBLIC_KEY':
      return await handleGetPublicKey(origin, sender);

    case 'SIGN_EVENT':
      return await handleSignEvent(message.event, origin, sender);

    case 'GENERATE_KEYPAIR':
      return await handleGenerateKeypair(message.passphrase);

    case 'IMPORT_KEYPAIR':
      return await handleImportKeypair(message.privateKey, message.passphrase);

    case 'UNLOCK_VAULT':
      return await handleUnlockVault(message.passphrase);

    case 'LOCK_VAULT':
      await lockNow();
      return { ok: true };

    case 'GET_KEYPAIR_STATUS':
      return await handleGetKeypairStatus();

    case 'SET_SESSION_KEY':
      return await handleSetSessionKey(message.privateKey);

    case 'VERIFY_PASSPHRASE':
      return await handleVerifyPassphrase(message.passphrase);

    case 'SEAL_LEGACY_KEY':
      return await handleSealLegacyKey(message.passphrase);

    case 'SET_SITE_DISABLED': {
      const site = webOrigin(message.origin);
      await setOriginDisabled(site, message.disabled === true);
      await syncScripts();
      await pushPageStates();
      return { ok: true };
    }

    case 'SET_SITE_TRUSTED': {
      const site = webOrigin(message.origin);
      if (message.trusted === true) await addTrustedOrigin(site);
      else await removeTrustedOrigin(site);
      await pushPageStates();
      return { ok: true };
    }

    case 'GET_SITE_STATE': {
      const site = webOrigin(message.origin);
      const [disabled, trusted] = await Promise.all([getDisabledOrigins(), getTrustedOrigins()]);
      return { disabled: Object.hasOwn(disabled, site), trusted: Object.hasOwn(trusted, site) };
    }

    case 'APPROVE_SIGNING': {
      const entry = pendingApprovals.get(message.requestId);
      if (entry) {
        pendingApprovals.delete(message.requestId);
        const approved = message.approved === true;
        // Only an explicit `trust: true` trusts the site: a missing field is "once".
        entry.resolve({ approved, trust: approved && message.trust === true });
      }
      return { ok: true };
    }

    case 'APPROVAL_KEEPALIVE':
      // the approve window pings while it is open, so the worker outlives a slow decision
      return { ok: pendingApprovals.has(message.requestId) };

    case 'NIP44_ENCRYPT':
      return await handleNip44Encrypt(message.pubkey, message.plaintext, origin);

    case 'NIP44_DECRYPT':
      return await handleNip44Decrypt(message.pubkey, message.ciphertext, origin);

    case 'SIDESTR_SIGN_TRANSACTION':
      return await spends.request({ chain: message.chain, tx: message.tx }, origin);

    case 'SIDESTR_REQUEST':
      return spends.describe(message.id);

    case 'SIDESTR_SIGN_DIGESTS':
      return await spends.signDigests(message.id, message.digests);

    case 'SIDESTR_DONE':
      spends.done(message.id, { result: message.result, error: message.error });
      return { ok: true };

    case 'SIDESTR_KEEPALIVE':
      // the spend window pings while it is open, so the worker outlives a slow decision
      return { ok: spends.pending.has(message.id) };

    case 'CREATE_NIP98_AUTH_HEADER':
      return await createNip98AuthHeader(
        origin,
        message.url,
        message.method,
        message.hasBody === true,
        message.bodyHash
      );

    case 'NIP98_NOTICE':
      await handleNip98Notice(origin, message.targetOrigin);
      return null;

    default:
      throw new Error(`Unknown message type: ${type}`);
  }
}

const NIP98_TYPES = new Set(['CREATE_NIP98_AUTH_HEADER', 'NIP98_NOTICE']);

// The origin of an http(s) address from the popup, in the form Chrome reports it.
function webOrigin (value) {
  let url;
  try { url = new URL(String(value)); } catch { throw new Error('Not a web address'); }
  if (!/^https?:$/.test(url.protocol)) throw new Error('Not a web address');
  return url.origin;
}

/**
 * What the page's bridge needs to know, for one origin. A page that is not
 * trusted gets nip98 false whatever else is true, so it learns nothing about
 * the lock state, the auto-sign setting or the trusted list.
 */
async function computePageState (origin) {
  const [hasKey, autoSign, trusted, disabled, sidestr] = await Promise.all([
    hasKeypair(), getAutoSign(), getTrustedOrigins(), getDisabledOrigins(), loadSidestrSettings(chrome.storage.local)
  ]);
  if (!origin || Object.hasOwn(disabled, origin)) return { nip98: false, sidestr: false };
  return { nip98: hasKey && autoSign && Object.hasOwn(trusted, origin), sidestr: sidestr.enabled };
}

// tabId -> { origin, key }: the state each tab's page was last given, so a push
// goes only to a page whose answer changed. A page that is told nothing new
// cannot time when the person locks or unlocks.
const pageStates = new Map();

async function handlePageHello (origin, sender) {
  const state = await computePageState(origin);
  if (origin && sender?.tab?.id != null) {
    pageStates.set(sender.tab.id, { origin, key: JSON.stringify(state) });
  }
  return state;
}

let pushing = null;
let pushAgain = false;

/** Tell every open page whose state changed (coalescing overlapping requests). */
function pushPageStates () {
  if (!chrome.tabs?.query) return Promise.resolve();
  if (pushing) {
    pushAgain = true;
    return pushing;
  }
  pushing = (async () => {
    do {
      pushAgain = false;
      await pushPageStatesOnce();
    } while (pushAgain);
  })().catch(() => {}).finally(() => { pushing = null; });
  return pushing;
}

async function pushPageStatesOnce () {
  let tabs;
  try { tabs = await chrome.tabs.query({}); } catch { return; }
  for (const tab of tabs ?? []) {
    if (tab.id == null || !/^https?:\/\//.test(tab.url || '')) continue;
    const origin = new URL(tab.url).origin;
    const state = await computePageState(origin);
    const key = JSON.stringify(state);
    const known = pageStates.get(tab.id);
    // A page this worker has not met (it restarted since) is told only good news:
    // it may be holding "nip98 true" it can no longer use, never the reverse.
    if (known?.origin === origin ? known.key === key : !state.nip98) continue;
    try {
      // The tab may have moved on since its URL was read; the bridge drops a
      // state that names another site.
      await chrome.tabs.sendMessage(tab.id, { type: 'PAGE_STATE', origin, ...state }, { frameId: 0 });
      pageStates.set(tab.id, { origin, key });
    } catch {
      // The tab has no bridge (a page Podkey is switched off for, or still loading).
    }
  }
}

/**
 * Lock: drop the in-memory key, keep the encrypted vault, deny every open prompt.
 */
async function lockNow () {
  await clearSessionKey();
  disarmIdleTimer();
  denyAllPending();
  await updateActionBadge();
  await pushPageStates();
  if (DEBUG) console.log('[Podkey] Vault locked');
}

/** Locking while a prompt is open answers it with a no, so that signature never happens. */
function denyAllPending () {
  for (const [requestId, entry] of pendingApprovals) {
    pendingApprovals.delete(requestId);
    entry.resolve({ approved: false, trust: false, locked: true });
    if (entry.windowId != null) chrome.windows?.remove?.(entry.windowId)?.catch?.(() => {});
  }
}

// One prompt at a time per site, whatever it is for (consent, sign-in, unlock),
// so a page cannot stack windows: later requests from the site wait their turn.
const slots = new Map();

function runExclusive (origin, fn) {
  const previous = slots.get(origin) ?? Promise.resolve();
  const run = previous.then(fn);
  const tail = run.catch(() => {});
  slots.set(origin, tail);
  tail.then(() => { if (slots.get(origin) === tail) slots.delete(origin); });
  return run;
}

// After a no, a site is not asked again for this long (answered "no" at once).
const PROMPT_COOLDOWN_MS = 30_000;
const deniedUntil = new Map();

/** Ask the person, unless the site was told no moments ago. Call inside runExclusive. */
async function askConsent (origin, action, eventPreview, options) {
  const now = Date.now();
  for (const [site, until] of deniedUntil) if (until <= now) deniedUntil.delete(site);
  if (deniedUntil.has(origin)) return { approved: false, trust: false };

  const decision = await showPermissionPrompt(origin, action, eventPreview, options);
  // A lock that closed the prompt is not the person saying no.
  if (!decision.approved && !decision.locked) deniedUntil.set(origin, Date.now() + PROMPT_COOLDOWN_MS);
  return decision;
}

// Closing a spend or approval window rejects its pending request immediately.
// (Guarded: some unit tests' chrome stubs have no windows.onRemoved API.)

/**
 * sidestr spends (sidestr/spec proposals/browser-signer.md). Each one opens the
 * spend window, which reads the chain itself and shows the spend; the key stays
 * here and signs only the sighashes that window computed, once, after the
 * person confirms. See src/sidestr/spends.js.
 */
const spends = createSpends({
  exclusive: (origin, run) => runExclusive(origin, run),
  // A locked Podkey opens its unlock window only for a site the person trusts;
  // any other site is told to ask again once Podkey is unlocked.
  ensureUnlocked: async (origin) => {
    if (await hasKeypair()) return;
    if (!(await isTrustedOrigin(origin))) throw new Error('Podkey could not use your key. Open Podkey to unlock it or set one up, then try again.');
    await ensureUnlocked();
  },
  getKeypair: () => useKeypair(),
  signSighashes,
  openWindow: (id) => new Promise((resolve, reject) => {
    chrome.windows.create({
      url: `popup/spend.html?${new URLSearchParams({ id })}`,
      type: 'popup',
      width: 440,
      height: 720,
      focused: true
    }, (w) => (chrome.runtime.lastError ? reject(new Error(chrome.runtime.lastError.message)) : resolve(w?.id ?? null)));
  })
});

chrome.windows?.onRemoved?.addListener((windowId) => {
  spends.windowClosed(windowId);
  for (const [requestId, entry] of pendingApprovals) {
    if (entry.windowId !== null && entry.windowId === windowId) {
      pendingApprovals.delete(requestId);
      entry.resolve({ approved: false, trust: false });
    }
  }
});

/**
 * Coalesce concurrent unlock requests behind a SINGLE passphrase prompt.
 *
 * A page that logs in fires several key-using requests back to back —
 * `GET_PUBLIC_KEY` (identity), `SIGN_EVENT` (the NIP-42 relay AUTH), and
 * `nip44.decrypt` (gift-wrapped DMs). Each one used to hit `ensureUnlocked`
 * while the vault was still locked, open its OWN popup, and reject immediately.
 * The user therefore faced three passphrase prompts, and the rejected
 * `nip44.decrypt` made encrypted DMs silently un-readable (the relying app saw a
 * "locked" error, not a decryptable message). Here the first locked caller opens
 * ONE popup and every concurrent caller awaits the same unlock; a single
 * passphrase entry — which writes the key into `chrome.storage.session` — resolves
 * them all. `chrome.storage.onChanged` reliably wakes the MV3 service worker, so
 * the wait survives an idle eviction of the background. Returns `true` if the
 * vault became unlocked, `false` on timeout.
 */
let pendingUnlock = null;

function awaitUnlock () {
  if (pendingUnlock) return pendingUnlock;

  pendingUnlock = new Promise((resolve) => {
    let settled = false;
    let timer;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      chrome.storage.onChanged.removeListener(onChange);
      clearTimeout(timer);
      pendingUnlock = null;
      resolve(ok);
    };
    // Any write to session storage may be the unlocked key landing — confirm
    // with hasKeypair() rather than assuming.
    const onChange = async (_changes, area) => {
      if (area === 'session' && (await hasKeypair())) finish(true);
    };
    chrome.storage.onChanged.addListener(onChange);
    // Two minutes for the user to find the popup and type their passphrase.
    timer = setTimeout(() => finish(false), 120000);
    // Only prompt if the key didn't already land in the race window between the
    // caller's hasKeypair() check and this listener being registered.
    hasKeypair().then((already) => (already ? finish(true) : openUnlockPopup()));
  });

  return pendingUnlock;
}

/**
 * Ensure the private key is unlocked in the session before a signing or
 * key-reading operation. Distinguishes three states so the error is actionable:
 *   - unlocked (session key present) -> returns
 *   - locked (encrypted vault on disk, no session key) -> opens ONE unlock UI,
 *     waits for the user's single passphrase entry (shared across concurrent
 *     callers), then returns; only throws if the unlock times out
 *   - empty (no vault at all) -> throws a "generate or import" error
 */
async function ensureUnlocked () {
  if (await hasKeypair()) return;

  const { podkey_passkey: passkey } = await chrome.storage.local.get(['podkey_passkey']);
  if ((await hasVault()) || passkey) {
    const unlocked = await awaitUnlock();
    if (unlocked && (await hasKeypair())) return;
    throw new Error('Podkey is locked. Open Podkey, unlock it, and try again.');
  }
  throw new Error('No key in Podkey. Open the extension to generate or import a key first.');
}

// An untrusted page that was just approved is still untrusted: if Podkey then
// cannot unlock, it hears one text whether the key is locked or missing.
async function ensureUnlockedFor (wasTrusted) {
  try {
    await ensureUnlocked();
  } catch (error) {
    if (wasTrusted) throw error;
    throw new Error('Podkey could not use your key. Open Podkey to unlock it or set one up, then try again.');
  }
}

/**
 * Best-effort: surface the popup so the user can unlock. Never throws — the
 * caller still rejects with the "locked" message if the window cannot open.
 */
function openUnlockPopup () {
  try {
    chrome.windows.create({
      url: 'popup/popup.html',
      type: 'popup',
      width: 400,
      height: 560,
      focused: true
    });
  } catch (e) {
    if (DEBUG) console.log('[Podkey] Could not open unlock popup:', e.message);
  }
}

/**
 * Get public key with user permission
 */
async function handleGetPublicKey (origin, _sender) {
  return runExclusive(origin, async () => {
    // The person is asked before anything else: an untrusted page learns nothing
    // about the lock state from how it is answered, and cannot open unlock windows.
    const wasTrusted = await isTrustedOrigin(origin);
    if (!wasTrusted) {
      const { approved, trust } = await askConsent(origin, 'read your public key');
      if (!approved) throw new Error('User denied permission');
      // Trust this origin unless the user chose "Approve once"
      if (trust) await addTrustedOrigin(origin);
    }
    // Require an unlocked key (locked vault -> opens unlock UI; no key -> setup).
    await ensureUnlockedFor(wasTrusted);

    const keypair = await useKeypair();
    if (!keypair || !keypair.publicKey || typeof keypair.publicKey !== 'string') {
      throw new Error('Invalid keypair format');
    }
    return String(keypair.publicKey);
  });
}

// A page's event is rebuilt from the four fields that are signed, after checking
// each is the type NIP-01 serialises them as, so the id always matches the
// contents and nothing else the page attached is signed or returned.
function cleanEvent (input) {
  // NIP-07 clients may leave out empty tags and content; a field that is there must be right.
  const event = input && typeof input === 'object' && !Array.isArray(input)
    ? { ...input, tags: input.tags === undefined ? [] : input.tags, content: input.content === undefined ? '' : input.content }
    : input;
  const ok = event && typeof event === 'object' &&
    Number.isSafeInteger(event.kind) && event.kind >= 0 &&
    Number.isSafeInteger(event.created_at) && event.created_at >= 0 &&
    typeof event.content === 'string' &&
    Array.isArray(event.tags) &&
    event.tags.every((tag) => Array.isArray(tag) && tag.every((v) => typeof v === 'string'));
  if (!ok) {
    throw new Error('Invalid event: kind and created_at must be integers, tags an array of string arrays, content a string');
  }
  return { kind: event.kind, created_at: event.created_at, tags: event.tags, content: event.content };
}

/**
 * Sign event with user permission
 */
async function handleSignEvent (event, origin, _sender) {
  const unsigned = cleanEvent(event);

  return runExclusive(origin, async () => {
    // A trusted origin signs without a prompt — the same trust model already used
    // by GET_PUBLIC_KEY and nip44.{encrypt,decrypt} (decrypting DMs is strictly
    // more sensitive than signing, and is silent for trusted origins). An
    // untrusted origin always prompts, and approving it establishes revocable
    // trust. isSolidAuth only tunes the wording of the first-contact prompt.
    const wasTrusted = await isTrustedOrigin(origin);
    if (!wasTrusted) {
      const isSolidAuth = unsigned.kind === 27235;
      const actionLabel = isSolidAuth ? 'sign a Solid authentication event' : `sign an event (kind ${unsigned.kind})`;
      const previewData = buildEventPreviewPayload(unsigned);
      const { approved, trust } = await askConsent(origin, actionLabel, previewData);
      if (!approved) throw new Error('User denied signing');
      // Trust this origin unless the user chose "Approve once"
      if (trust) await addTrustedOrigin(origin);
    }
    await ensureUnlockedFor(wasTrusted);

    // The key is read only now, so locking while the prompt was open stopped this.
    const keypair = await useKeypair();
    if (!keypair) throw new Error('Podkey is locked. Open Podkey, unlock it, and try again.');
    const signedEvent = await signEvent(unsigned, keypair.privateKey);

    if (DEBUG) console.log('[Podkey] Event signed:', signedEvent.id.substring(0, 16) + '...');

    return signedEvent;
  });
}

/**
 * Resolve the user's keypair for an encryption request, gating on origin
 * trust exactly the way GET_PUBLIC_KEY / SIGN_EVENT do. The raw private key
 * never leaves the background service worker — only ciphertext/plaintext or a
 * conversation key is returned to the page.
 *
 * @param {string} origin - requesting page origin
 * @param {string} action - human-readable action for the permission prompt
 * @returns {Promise<{privateKey: string, publicKey: string}>}
 */
async function resolveKeypairForEncryption (origin, action) {
  return runExclusive(origin, async () => {
    const wasTrusted = await isTrustedOrigin(origin);
    if (!wasTrusted) {
      const { approved, trust } = await askConsent(origin, action);
      if (!approved) {
        throw new Error('User denied permission');
      }
      if (trust) {
        await addTrustedOrigin(origin);
      }
    }
    // Require an unlocked key (locked vault -> opens unlock UI; no key -> setup).
    await ensureUnlockedFor(wasTrusted);

    const keypair = await useKeypair();
    if (!keypair || typeof keypair.privateKey !== 'string') {
      throw new Error('Invalid keypair format');
    }
    return keypair;
  });
}

/**
 * NIP-44 (v2) encrypt: encrypt plaintext for a peer pubkey.
 * @param {string} peerPubkey - 64-char hex peer public key
 * @param {string} plaintext - message to encrypt
 * @param {string} origin - requesting page origin
 * @returns {Promise<string>} base64 NIP-44 payload
 */
async function handleNip44Encrypt (peerPubkey, plaintext, origin) {
  if (typeof peerPubkey !== 'string' || typeof plaintext !== 'string') {
    throw new Error('nip44.encrypt requires (pubkey, plaintext) strings');
  }

  const keypair = await resolveKeypairForEncryption(origin, 'encrypt a message (NIP-44)');
  const conversationKey = getConversationKey(keypair.privateKey, peerPubkey);
  return nip44Encrypt(plaintext, conversationKey);
}

/**
 * NIP-44 (v2) decrypt: decrypt a base64 payload from a peer pubkey.
 * @param {string} peerPubkey - 64-char hex peer public key
 * @param {string} ciphertext - base64 NIP-44 payload
 * @param {string} origin - requesting page origin
 * @returns {Promise<string>} decrypted plaintext
 */
async function handleNip44Decrypt (peerPubkey, ciphertext, origin) {
  if (typeof peerPubkey !== 'string' || typeof ciphertext !== 'string') {
    throw new Error('nip44.decrypt requires (pubkey, ciphertext) strings');
  }

  const keypair = await resolveKeypairForEncryption(origin, 'decrypt a message (NIP-44)');
  const conversationKey = getConversationKey(keypair.privateKey, peerPubkey);
  return nip44Decrypt(ciphertext, conversationKey);
}

/**
 * Generate a new keypair, seal it under the passphrase, and unlock the session.
 */
async function handleGenerateKeypair (passphrase) {
  try {
    const keypair = await generateKeypair();
    await createVault(keypair.privateKey, passphrase);     // encrypted at rest
    await storeKeypair(keypair.privateKey, keypair.publicKey); // unlocked session
    await armIdleTimer();
    await updateActionBadge();
    await pushPageStates();
    if (DEBUG) console.log('[Podkey] Keypair generated, sealed, and unlocked');

    return {
      publicKey: keypair.publicKey,
      did: `did:nostr:${keypair.publicKey}`
    };
  } catch (error) {
    console.error('[Podkey] Error generating keypair:', error);
    throw error;
  }
}

/**
 * Import an existing private key, seal it under the passphrase, and unlock.
 */
async function handleImportKeypair (privateKey, passphrase) {
  // Accept either raw 64-char hex or an `nsec1…` (NIP-19) key. Most Nostr apps
  // display keys in nsec form, so an existing-key import must handle it inline —
  // convert to Podkey's canonical hex without treating the format as an error.
  // `normalizeSecretKeyToHex` throws a neutral "Invalid key" on anything else.
  const hexKey = normalizeSecretKeyToHex(privateKey);

  // Derive public key (also validates the scalar is a usable secp256k1 key).
  const publicKey = getPublicKey(hexKey);

  await createVault(hexKey, passphrase);     // encrypted at rest (validates passphrase)
  await storeKeypair(hexKey, publicKey);     // unlocked session
  await armIdleTimer();
  await updateActionBadge();
  await pushPageStates();

  if (DEBUG) console.log('[Podkey] Keypair imported and sealed');

  return {
    publicKey,
    did: `did:nostr:${publicKey}`
  };
}

/**
 * Unlock the vault: decrypt the private key into the session with the
 * passphrase. Throws 'Incorrect passphrase' on a bad passphrase.
 */
async function handleUnlockVault (passphrase) {
  const privateKey = await unlockVault(passphrase);   // throws on wrong passphrase
  const publicKey = getPublicKey(privateKey);
  await storeKeypair(privateKey, publicKey);          // populate session cache
  // An unencrypted copy of the key this vault just gave up is spare. A
  // different key is never ours to delete: it waits to be exported or sealed.
  if ((await getLegacyPlaintextKey()) === privateKey) await removeLegacyPlaintextKey();
  await armIdleTimer();
  await updateActionBadge();
  await pushPageStates();

  if (DEBUG) console.log('[Podkey] Vault unlocked');

  return {
    publicKey,
    did: `did:nostr:${publicKey}`
  };
}

async function handleSetSessionKey (privateKey) {
  const hexKey = normalizeSecretKeyToHex(privateKey);
  const publicKey = getPublicKey(hexKey);
  const storedPublicKey = await getStoredPublicKey();
  if (storedPublicKey && storedPublicKey !== publicKey) {
    throw new Error('Passkey produced a different identity');
  }
  await storeKeypair(hexKey, publicKey);
  await armIdleTimer();
  await updateActionBadge();
  await pushPageStates();
  return { state: 'unlocked', exists: true, publicKey, did: `did:nostr:${publicKey}` };
}

/**
 * Check a passphrase by decrypting the vault with it (never by comparing
 * strings), for the popup to gate showing the key.
 */
async function handleVerifyPassphrase (passphrase) {
  if (typeof passphrase !== 'string') return { ok: false };
  try {
    await unlockVault(passphrase);
    return { ok: true };
  } catch {
    return { ok: false };
  }
}

/**
 * Seal a key that older builds left unencrypted into a vault. The plaintext
 * copy is deleted only after the vault has been written and decrypts back to
 * the same key, so no failure can lose it.
 */
async function handleSealLegacyKey (passphrase) {
  const legacy = await getLegacyPlaintextKey();
  if (!legacy) throw new Error('There is no unsealed key to protect');
  const privateKey = normalizeSecretKeyToHex(legacy);
  const publicKey = getPublicKey(privateKey);

  const { podkey_passkey: passkey } = await chrome.storage.local.get(['podkey_passkey']);
  if (await hasVault()) {
    // A vault of its own: only the same key may be dropped; a different one is never overwritten.
    const existing = await unlockVault(passphrase);
    if (existing !== privateKey) {
      throw new Error('Podkey already holds a different key. Export the old key first, then remove it.');
    }
  } else {
    if (passkey) throw new Error('Podkey already holds a passkey identity. Export the old key first, then remove it.');
    await createVault(privateKey, passphrase);
    if ((await unlockVault(passphrase)) !== privateKey) {
      await wipeVault();
      throw new Error('The sealed key did not read back; the old key was kept');
    }
  }

  await storeKeypair(privateKey, publicKey);
  await removeLegacyPlaintextKey();
  await armIdleTimer();
  await updateActionBadge();
  await pushPageStates();
  return await handleGetKeypairStatus();
}

/**
 * Get keypair status as one of three states the popup routes on:
 *   - 'unlocked' — session key present (returns publicKey/did)
 *   - 'locked'   — encrypted vault on disk, session cleared (returns the stored
 *                  publicKey so the unlock screen can show the identity)
 *   - 'none'     — no vault at all (show setup)
 */
async function handleGetKeypairStatus () {
  const legacyPlaintextKey = await hasLegacyPlaintextKey();
  if (await hasKeypair()) {
    const keypair = await getKeypair();
    return {
      state: 'unlocked',
      exists: true,
      publicKey: keypair.publicKey,
      did: `did:nostr:${keypair.publicKey}`,
      legacyPlaintextKey
    };
  }

  const { podkey_passkey: passkey } = await chrome.storage.local.get(['podkey_passkey']);
  if ((await hasVault()) || passkey) {
    const publicKey = await getStoredPublicKey();
    return {
      state: 'locked',
      exists: true,
      publicKey: publicKey || null,
      did: publicKey ? `did:nostr:${publicKey}` : null,
      legacyPlaintextKey
    };
  }

  // No session key, vault, or passkey config: a stored public key here is an
  // orphan from an interrupted setup. Clear it so it cannot later trip the
  // SET_SESSION_KEY different-identity guard against a fresh derivation.
  if (await getStoredPublicKey()) {
    await chrome.storage.local.remove(['podkey_public_key']);
  }

  return { state: 'none', exists: false, legacyPlaintextKey };
}

/**
 * Show permission prompt to user via a popup window.
 * Opens popup/approve.html and waits for the user to approve or deny.
 * Auto-denies after 60 seconds if no response.
 * @param {string} origin - The requesting origin
 * @param {string} action - Human-readable description of the action
 * @param {string} [eventPreview] - Optional preview of the event data
 * @returns {Promise<boolean>} True if user approved
 */
async function showPermissionPrompt (origin, action, eventPreview, { once = true } = {}) {
  const requestId = crypto.randomUUID();

  return new Promise((resolve) => {
    // Auto-deny after 60 seconds if no response
    const timeout = setTimeout(() => {
      if (pendingApprovals.has(requestId)) {
        pendingApprovals.delete(requestId);
        console.log(`[Podkey] Signing request ${requestId} timed out, auto-denying`);
        resolve({ approved: false, trust: false });
      }
    }, 60000);

    const entry = {
      windowId: null,
      origin,
      resolve: (decision) => {
        clearTimeout(timeout);
        resolve(decision);
      }
    };
    pendingApprovals.set(requestId, entry);

    const params = new URLSearchParams({
      id: requestId,
      origin: origin || 'Unknown',
      action: action || 'sign',
      preview: eventPreview || ''
    });
    // The page behind a sign-in prompt has already been answered, so there is
    // no single request to approve: that prompt offers trust or nothing.
    if (!once) params.set('once', '0');

    const created = chrome.windows.create({
      url: `popup/approve.html?${params.toString()}`,
      type: 'popup',
      width: 420,
      height: 540,
      focused: true
    });
    if (created && typeof created.then === 'function') {
      created.then((win) => {
        if (pendingApprovals.has(requestId)) entry.windowId = win?.id ?? null;
      }).catch(() => {});
    }
  });
}

/**
 * Encode signed event to Authorization header value
 * @param {object} signedEvent - Signed Nostr event
 * @returns {string} Base64-encoded event for Authorization header
 */
function encodeNip98Header (signedEvent) {
  const eventJson = JSON.stringify(signedEvent);
  // Use btoa for base64 encoding (available in service workers)
  return btoa(eventJson);
}


/**
 * Check if an origin is likely a Solid server
 * @param {string} origin - Origin to check
 * @returns {boolean}
 */
function isLikelySolidServer (origin) {
  let hostname;
  try {
    hostname = new URL(origin).hostname;
  } catch {
    return false;
  }

  const trustedHosts = [
    'solid.social',
    'solidcommunity.net',
    'inrupt.net',
    'solidweb.org'
  ];

  return trustedHosts.some(trusted =>
    hostname === trusted || hostname.endsWith('.' + trusted)
  );
}

// Fetch and XHR upper-case these six before sending; any other method goes out
// as the page wrote it, and the `method` tag has to match what is sent.
const NORMALISED_METHODS = /^(?:delete|get|head|options|post|put)$/i;

// Sites asked since this worker started whether they may sign the person in:
// one open prompt per site, and a "no" is not asked again until a restart.
const nip98Asked = new Set();

function askToAuthenticate (caller) {
  if (nip98Asked.has(caller)) return;
  nip98Asked.add(caller);
  runExclusive(caller, async () => {
    if (await isTrustedOrigin(caller)) {
      nip98Asked.delete(caller);
      return;
    }
    const { approved, locked } = await askConsent(caller, 'sign you in to Solid servers and use your key', '', { once: false });
    if (locked) nip98Asked.delete(caller);
    if (!approved) return;
    await addTrustedOrigin(caller);
    nip98Asked.delete(caller);
  }).catch(() => {});
}

async function hasKeySetUp () {
  if (await hasKeypair()) return true;
  const { podkey_passkey: passkey } = await chrome.storage.local.get(['podkey_passkey']);
  return (await hasVault()) || Boolean(passkey);
}

/**
 * A page tells Podkey, fire and forget, which server it is about to call. An
 * untrusted page can start the sign-in prompt only for a well-known Solid host:
 * a prompt for any server the person uses would tell the page which they use.
 * @param {string|null} caller - Origin of the page, as Chrome reports it
 * @param {string} targetOrigin - Origin the page is about to call
 */
async function handleNip98Notice (caller, targetOrigin) {
  if (!caller || typeof targetOrigin !== 'string') return;
  let target;
  try { target = new URL(targetOrigin); } catch { return; }
  if (!/^https?:$/.test(target.protocol) || !isLikelySolidServer(target.origin)) return;

  // "A key is set up", not "unlocked": whether the window opens must not tell the page the lock state.
  const [hasKey, autoSign, trusted] = await Promise.all([hasKeySetUp(), getAutoSign(), getTrustedOrigins()]);
  if (!hasKey || !autoSign || Object.hasOwn(trusted, caller)) return;
  askToAuthenticate(caller);
}

/**
 * Create a NIP-98 auth header for a page's request (asked for by the content script).
 * Two phases: when the page has a body and the worker would sign, it answers
 * {needHash:true} and the page asks again with the body's SHA-256.
 * @param {string|null} caller - Origin of the asking page, as Chrome reports it
 * @param {string} url - Absolute request URL
 * @param {string} method - HTTP method
 * @param {boolean} hasBody - whether the request carries a body
 * @param {string|null} bodyHash - SHA-256 of the body, hex, computed in the page
 * @returns {Promise<{token: string}|{needHash: true}|null>} null means no header
 */
async function createNip98AuthHeader (caller, url, method, hasBody, bodyHash = null) {
  try {
    const target = new URL(url);
    if (!caller || !/^https?:$/.test(target.protocol) || typeof method !== 'string' || !method) return null;
    const verb = NORMALISED_METHODS.test(method) ? method.toUpperCase() : method;
    target.hash = '';

    // The same reads for every request, then no more waiting before a refusal:
    // how long "no" takes must not tell a page which servers the person uses.
    const [hasKey, autoSign, trusted] = await Promise.all([hasKeypair(), getAutoSign(), getTrustedOrigins()]);
    if (!hasKey || !autoSign) return null;

    // A token is the person's signature, so it is only made for a page they
    // trust, exactly as SIGN_EVENT is. Any other page gets none; the sign-in
    // prompt, for well-known Solid hosts only, comes from NIP98_NOTICE.
    if (!Object.hasOwn(trusted, caller)) return null;

    // Podkey signs in to servers the person trusts and to the well-known Solid
    // hosts. Being signed in to is not trust: a server gains nothing else by it.
    if (!Object.hasOwn(trusted, target.origin) && !isLikelySolidServer(target.origin)) return null;

    // The hash is computed in the page, the only place where FormData /
    // URLSearchParams / streamed bodies survive intact.
    const resolvedBodyHash = typeof bodyHash === 'string' && /^[0-9a-f]{64}$/.test(bodyHash) ? bodyHash : '';
    if (!resolvedBodyHash && hasBody) return { needHash: true };

    // Always create a fresh signed event (no caching -- reusing signed events
    // causes replay issues and servers with replay protection reject them).
    // created_at has 1-second resolution, so a random nonce tag guarantees a
    // distinct event id for repeated identical requests within the same second.
    const event = {
      kind: 27235,
      content: '',
      created_at: Math.floor(Date.now() / 1000),
      tags: [
        ['u', target.href],
        ['method', verb],
        ['nonce', bytesToHex(crypto.getRandomValues(new Uint8Array(16)))]
      ]
    };

    if (resolvedBodyHash) {
      event.tags.push(['payload', resolvedBodyHash]);
    }

    const keypair = await useKeypair();
    if (!keypair) return null;
    const signedEvent = await signEvent(event, keypair.privateKey);

    if (DEBUG) {
      console.log('[Podkey] NIP-98 event:', JSON.stringify(signedEvent));
      console.log('[Podkey] Public key (did:nostr):', `did:nostr:${keypair.publicKey}`);
    }

    return { token: `Nostr ${encodeNip98Header(signedEvent)}` };
  } catch (error) {
    console.error('[Podkey] Error creating NIP-98 auth header:', error);
    return null;
  }
}

// Note: Blocking webRequest listeners require webRequestBlocking permission,
// which is deprecated in Manifest V3 and only available for enterprise extensions.
// Instead, we use JavaScript-level interception via content scripts.
// See src/injected.js for fetch/XMLHttpRequest interception.

if (DEBUG) console.log('[Podkey] NIP-98 auto-auth: Using JavaScript-level interception (see injected.js)');
