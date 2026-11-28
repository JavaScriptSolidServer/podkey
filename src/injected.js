/**
 * Podkey - Content Script (the bridge)
 * Runs in the isolated world, registered by src/content-scripts.js.
 *
 * window.nostr (src/nostr-provider.js) and the fetch/XHR interceptor
 * (src/nip98-interceptor.js) run in the page's own world and share no
 * chrome.* access with this script. It only relays messages between them and
 * the extension background via CustomEvents, and never touches chrome.storage:
 * the worker pushes the two flags the page needs ('PAGE_STATE').
 */

// When the extension is reloaded, updated, or disabled while this page stays
// open, the content script is orphaned: every chrome.runtime.* call throws
// "Extension context invalidated." High-frequency callers (e.g. Proton's
// event-manager poll fires a fetch per tick) would otherwise flood the console
// with an identical stack forever. Latch the dead context on first sight, tell
// the page-context interceptor to un-patch, and answer all later requests with
// a silent null. A tab reload re-injects fresh scripts against the live context.
let podkeyContextValid = true;

function respondNip98 (id, result) {
  window.dispatchEvent(new CustomEvent('podkey-nip98-response', {
    detail: { id, result: result || null }
  }));
}

function isDeadContextError (message) {
  return /Extension context invalidated|message port closed|receiving end does not exist/i.test(message || '');
}

function disablePodkeyOnDeadContext () {
  if (!podkeyContextValid) return; // log + signal exactly once
  podkeyContextValid = false;
  console.warn(
    '[Podkey] Extension context invalidated (extension was reloaded/updated). ' +
    'NIP-98 injection disabled for this page — reload the tab to re-enable.'
  );
  // Ask the page-context interceptor to restore native fetch/XHR so it stops
  // round-tripping to a dead extension on every request.
  window.dispatchEvent(new CustomEvent('podkey-nip98-disable'));
}

// Listen for NIP-98 auth requests from page context. The request body never
// crosses this boundary -- the page computes its SHA-256 (the only place
// FormData / URLSearchParams / streamed bodies survive intact) and sends the
// hex digest only after the worker has answered {needHash:true}. Everything
// the page sends is checked here before it is forwarded.
window.addEventListener('podkey-nip98-request', async (event) => {
  const detail = event.detail || {};
  const { id } = detail;

  // Fast path: context already known dead, or chrome.runtime torn down
  // (runtime.id becomes undefined in an orphaned content script).
  if (!podkeyContextValid || !chrome.runtime?.id) {
    disablePodkeyOnDeadContext();
    respondNip98(id, null);
    return;
  }

  const { url, method } = detail;
  if (typeof url !== 'string' || typeof method !== 'string') {
    respondNip98(id, null);
    return;
  }
  const message = { type: 'CREATE_NIP98_AUTH_HEADER', url, method, hasBody: detail.hasBody === true };
  if (typeof detail.bodyHash === 'string' && /^[0-9a-f]{64}$/.test(detail.bodyHash)) {
    message.bodyHash = detail.bodyHash;
  }
  try {
    const response = await chrome.runtime.sendMessage(message);

    if (chrome.runtime.lastError) {
      throw new Error(chrome.runtime.lastError.message);
    }

    // Only the three documented answers reach the page.
    if (response && typeof response.token === 'string') {
      respondNip98(id, { token: response.token });
    } else if (response && response.needHash === true) {
      respondNip98(id, { needHash: true });
    } else {
      respondNip98(id, null);
    }
  } catch (error) {
    // The orphaned-context error is expected after an extension reload: latch
    // and go quiet instead of logging per request. Anything else is a genuine
    // fault worth surfacing.
    if (isDeadContextError(error?.message)) {
      disablePodkeyOnDeadContext();
    } else {
      console.error('[Podkey] Error handling NIP-98 request:', error);
    }
    respondNip98(id, null);
  }
});

// The page saw a request while signing is off for it. Tell the worker which
// origin, so Podkey can offer to trust it. Fire and forget: nothing waits.
window.addEventListener('podkey-nip98-notice', (event) => {
  const targetOrigin = event.detail?.targetOrigin;
  if (!podkeyContextValid || !chrome.runtime?.id || typeof targetOrigin !== 'string') return;
  try {
    if (new URL(targetOrigin).origin !== targetOrigin) return;
    Promise.resolve(chrome.runtime.sendMessage({ type: 'NIP98_NOTICE', targetOrigin })).catch((error) => {
      if (isDeadContextError(error?.message)) disablePodkeyOnDeadContext();
    });
  } catch { /* not an origin, or the context just died */ }
});

// What the page may know: whether NIP-98 signing is on for it (the worker
// answers false for any origin that is not trusted, whatever else is true)
// and whether sidechain spends are on. The latter becomes
// <html data-podkey-sidestr="on|off">, which window.nostr.sidestr.enabled
// reads; both go to the interceptor as 'podkey-state'.
function applyPageState (state) {
  if (!state || typeof state.nip98 !== 'boolean' || typeof state.sidestr !== 'boolean') return;
  document.documentElement?.setAttribute?.('data-podkey-sidestr', state.sidestr ? 'on' : 'off');
  window.dispatchEvent(new CustomEvent('podkey-state', {
    detail: { nip98: state.nip98, sidestr: state.sidestr }
  }));
}

// The worker pushes a fresh answer whenever it changes.
chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender?.id !== chrome.runtime.id || message?.type !== 'PAGE_STATE') return;
  // Addressed to the site the tab showed when the worker looked; not ours if it has moved on.
  if (message.origin !== window.location.origin) return;
  applyPageState(message);
});

// And this asks: on load, and again when the page comes back from the
// back-forward cache, where it heard none of the pushes sent meanwhile.
function sayHello () {
  try {
    Promise.resolve(chrome.runtime.sendMessage({ type: 'PAGE_HELLO' }))
      .then(applyPageState)
      // A failed hello is not by itself a dead context: only latch on the real thing.
      .catch((error) => { if (/Extension context invalidated/i.test(error?.message)) disablePodkeyOnDeadContext(); });
  } catch { /* the context is already gone: the interceptor stays on its defaults */ }
}
sayHello();
window.addEventListener('pageshow', (event) => { if (event.persisted && podkeyContextValid) sayHello(); });

// Allowed message types that can be forwarded to the background script
const ALLOWED_TYPES = new Set([
  'GET_PUBLIC_KEY',
  'SIGN_EVENT',
  'NIP44_ENCRYPT',
  'NIP44_DECRYPT',
  'SIDESTR_SIGN_TRANSACTION'
]);

// Listen for requests from the injected script (NIP-07 relay)
window.addEventListener('podkey-request', async (event) => {
  const { id, type, ...data } = event.detail;

  console.log('[Podkey] Received request:', type, 'from page');

  if (!ALLOWED_TYPES.has(type)) {
    console.warn('[Podkey] Rejected unknown request type:', type);
    window.dispatchEvent(new CustomEvent('podkey-response', {
      detail: { id, error: 'Unknown request type' }
    }));
    return;
  }

  // Only forward known safe fields per message type
  const safeData = {};
  if (type === 'SIGN_EVENT' && data.event) {
    safeData.event = data.event;
  } else if (type === 'NIP44_ENCRYPT' || type === 'NIP44_DECRYPT') {
    if (data.pubkey) safeData.pubkey = String(data.pubkey);
    if (data.plaintext !== undefined) safeData.plaintext = String(data.plaintext || '');
    if (data.ciphertext !== undefined) safeData.ciphertext = String(data.ciphertext);
  } else if (type === 'SIDESTR_SIGN_TRANSACTION') {
    // Shape only; the background checks both and the spend window checks the rest.
    safeData.chain = typeof data.chain === 'string' ? data.chain : '';
    safeData.tx = typeof data.tx === 'string' ? data.tx : '';
  }

  try {
    // Forward to background script with only validated fields
    const response = await chrome.runtime.sendMessage({
      type,
      ...safeData
    });

    // Check for Chrome extension errors
    if (chrome.runtime.lastError) {
      throw new Error(chrome.runtime.lastError.message);
    }

    // Handle undefined/null responses
    if (response === undefined || response === null) {
      throw new Error('No response from extension');
    }

    // Check if response has an error
    if (response && typeof response === 'object' && response.error) {
      console.error('[Podkey] Background error:', response.error);
      window.dispatchEvent(new CustomEvent('podkey-response', {
        detail: {
          id,
          error: response.error,
          ...(typeof response.code === 'string' ? { code: response.code } : {})
        }
      }));
      return;
    }

    // Send response back to page
    // Ensure we pass the response directly (could be string, object, etc.)
    window.dispatchEvent(new CustomEvent('podkey-response', {
      detail: {
        id,
        result: response
      }
    }));
  } catch (error) {
    console.error('[Podkey] Error handling request:', error);
    // Send error back to page
    window.dispatchEvent(new CustomEvent('podkey-response', {
      detail: {
        id,
        error: error.message || String(error)
      }
    }));
  }
});

console.log('[Podkey] Content script loaded');
