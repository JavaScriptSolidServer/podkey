/**
 * NIP-98 HTTP Auth Interceptor
 * Runs in the page's own (MAIN) world at document_start, registered by
 * src/content-scripts.js and bundled with scripts/bundle.js so the helpers in
 * src/auth-header-utils.js are the only copy. It has no chrome.* access: it
 * talks to the bridge (src/injected.js) with window CustomEvents.
 */

import {
  fetchCallHasAuthorization,
  normalizeFetchCall,
  resolveTargetUrl,
  shouldRetryUnsigned,
  withAuthorization
} from './auth-header-utils.js';

(function () {
  'use strict';

  // Set to true for verbose request-flow logging. Off by default; this script
  // never logs the Authorization header value or any token.
  const DEBUG = false;

  // Only inject once
  if (window.__podkey_nip98_intercepted) {
    return;
  }
  window.__podkey_nip98_intercepted = true;

  // Store original functions
  const originalFetch = window.fetch;
  const originalXHROpen = XMLHttpRequest.prototype.open;
  const originalXHRSend = XMLHttpRequest.prototype.send;
  const originalXHRAbort = XMLHttpRequest.prototype.abort;
  const originalXHRSetRequestHeader = XMLHttpRequest.prototype.setRequestHeader;

  // Before the bridge has said anything, act as if signing is on but wait only
  // a second; once it has, the worker is awake and 2 s is plenty.
  const FIRST_TIMEOUT_MS = 1000;
  const TIMEOUT_MS = 2000;

  // What the bridge last told us ('podkey-state'). null until it speaks.
  let state = null;
  const onState = (event) => {
    const detail = event && event.detail;
    if (detail && typeof detail.nip98 === 'boolean') state = { nip98: detail.nip98 };
  };
  window.addEventListener('podkey-state', onState);

  // Target origins where a signed GET/HEAD failed before any response (#33),
  // so later requests go unsigned. Per page, in memory, shared by fetch and
  // XHR; never persisted and never sent to the extension.
  const unsignedOrigins = new Set();
  // Origins already reported to the bridge while signing is off (once each).
  const noticed = new Set();

  const isRequest = (value) => typeof Request !== 'undefined' && value instanceof Request;
  const isStream = (value) => typeof ReadableStream !== 'undefined' && value instanceof ReadableStream;

  // Bodies we can hash. FormData is intentionally unsupported: NIP-98 defines
  // no canonical hash for multipart bodies, so it carries no payload tag.
  function isHashableBody (body) {
    if (body === undefined || body === null || body === '') return false;
    return typeof body === 'string' || body instanceof URLSearchParams ||
      body instanceof Blob || body instanceof ArrayBuffer || ArrayBuffer.isView(body);
  }

  // Compute the NIP-98 `payload` body hash here in the page realm, where the
  // body object is still intact (FormData / URLSearchParams / Blob cannot be
  // structured-cloned to the background service worker faithfully). `source`
  // is a body value or a Request, which is read from a clone so the one being
  // sent stays unused.
  async function bodyToHashHex (source) {
    let bytes;
    if (isRequest(source)) {
      bytes = new Uint8Array(await source.clone().arrayBuffer());
    } else if (typeof source === 'string') {
      bytes = new TextEncoder().encode(source);
    } else if (source instanceof URLSearchParams) {
      bytes = new TextEncoder().encode(source.toString());
    } else if (source instanceof Blob) {
      bytes = new Uint8Array(await source.arrayBuffer());
    } else if (source instanceof ArrayBuffer) {
      bytes = new Uint8Array(source);
    } else {
      bytes = new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    }
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  }

  // What the call sends as a body: whether NIP-98 can hash it, what to hash,
  // and whether it can be sent a second time (a ReadableStream cannot).
  function describeBody (input, init) {
    if (init && init.body !== undefined) {
      return { hasBody: isHashableBody(init.body), source: init.body, replayable: !isStream(init.body), fromRequest: false };
    }
    if (isRequest(input) && input.body !== null) {
      const multipart = /^multipart\/form-data/i.test(input.headers.get('content-type') || '');
      return { hasBody: !multipart, source: input, replayable: true, fromRequest: true };
    }
    return { hasBody: false, source: null, replayable: true, fromRequest: false };
  }

  // Signing is off for this page: no round trip and no hashing. Tell the
  // bridge once per origin so Podkey can offer to trust it; never awaited.
  function noticeOnce (origin) {
    if (noticed.has(origin)) return;
    noticed.add(origin);
    window.dispatchEvent(new CustomEvent('podkey-nip98-notice', { detail: { targetOrigin: origin } }));
  }

  // One page → bridge → worker exchange. Resolves with the worker's answer
  // (null | {token} | {needHash:true}) or null on timeout.
  function roundTrip (detail, timeoutMs) {
    return new Promise((resolve) => {
      const id = typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : Math.random().toString(36).slice(2);
      let timer = null;
      const handler = (event) => {
        if (event.detail && event.detail.id === id) {
          window.removeEventListener('podkey-nip98-response', handler);
          clearTimeout(timer);
          resolve(event.detail.result || null);
        }
      };
      window.addEventListener('podkey-nip98-response', handler);
      timer = setTimeout(() => {
        window.removeEventListener('podkey-nip98-response', handler);
        resolve(null);
      }, timeoutMs);
      window.dispatchEvent(new CustomEvent('podkey-nip98-request', { detail: { id, ...detail } }));
    });
  }

  // Ask for an Authorization value. Two phases, so a body is hashed only for a
  // request the worker has already agreed to sign: first without a hash (with
  // `hasBody`), then, if the worker answers {needHash:true}, with it.
  // `body.hash()` hashes lazily. Resolves with the token or null.
  async function requestToken (url, method, body) {
    const origin = new URL(url).origin;
    if (unsignedOrigins.has(origin)) return null;
    if (state && !state.nip98) {
      noticeOnce(origin);
      return null;
    }
    const timeoutMs = state ? TIMEOUT_MS : FIRST_TIMEOUT_MS;
    let result = await roundTrip({ url, method, hasBody: body.hasBody }, timeoutMs);
    if (result && result.needHash === true) {
      if (!body.hasBody) return null;
      const bodyHash = await body.hash();
      result = await roundTrip({ url, method, hasBody: true, bodyHash }, timeoutMs);
    }
    return result && typeof result.token === 'string' ? result.token : null;
  }

  // A Request for the redirected endpoint, for the 401 retry of a Request
  // input: the URL of a Request cannot be changed, so rebuild it from our own
  // clone (consumed here) with the signed init on top.
  async function requestForUrl (url, source, signedInit) {
    const base = {
      method: source.method,
      credentials: source.credentials,
      mode: source.mode === 'navigate' ? undefined : source.mode,
      cache: source.cache,
      redirect: source.redirect,
      referrerPolicy: source.referrerPolicy,
      integrity: source.integrity,
      keepalive: source.keepalive,
      signal: source.signal
    };
    if (source.body !== null) base.body = await source.arrayBuffer();
    return new Request(url, { ...base, ...signedInit });
  }

  // Intercept fetch
  window.fetch = async function (input, init) {
    // Resolve the target once. Anything we cannot resolve to an http(s) URL is
    // not ours to sign: hand it to the native fetch untouched.
    let method;
    let href;
    try {
      const call = normalizeFetchCall(input, init);
      method = call.method;
      href = resolveTargetUrl(call.url, document.baseURI);
    } catch {
      href = null;
    }
    if (!href) return originalFetch.call(this, input, init);
    if (DEBUG) console.log('[Podkey] fetch() intercepted:', href, method);
    // Signing is off for this page: nothing to add, retry or copy.
    if (state && !state.nip98) {
      noticeOnce(new URL(href).origin);
      return originalFetch.call(this, input, init);
    }

    const body = describeBody(input, init);
    // Cloned before anything is sent: a send, or `new Request(input, init)`,
    // uses up the body, and the 401 retry needs a fresh one (#9).
    let retryInput = input;
    if (body.fromRequest) {
      try { retryInput = input.clone(); } catch { retryInput = null; }
    }
    let hashHex = null;
    const hashOf = (source) => async () => {
      if (hashHex === null) hashHex = await bodyToHashHex(source);
      return hashHex;
    };

    // Respect an Authorization header the page already set — on init.headers
    // or a Request input (e.g. Solid-OIDC DPoP). Overwriting would re-identify
    // the request as Podkey's NIP-98 and break the page's own auth. If that
    // auth fails with 401, the retry below still injects NIP-98. See #5.
    let signedInit = null;
    if (!fetchCallHasAuthorization(input, init)) {
      try {
        const token = await requestToken(href, method, { hasBody: body.hasBody, hash: hashOf(body.source) });
        if (token) {
          signedInit = withAuthorization(input, init, token);
          if (DEBUG) console.log('[Podkey] Added NIP-98 auth header');
        }
      } catch (error) {
        // Includes headers the native fetch would reject: it then raises its own error.
        console.error('[Podkey] Error adding NIP-98 auth:', error);
      }
    } else if (DEBUG) {
      console.log('[Podkey] Page already set Authorization — skipping injection');
    }

    let response;
    try {
      response = await originalFetch.call(this, input, signedInit || init);
    } catch (error) {
      // Our header made the request need a CORS preflight, and hosts that
      // don't answer preflights (e.g. GitHub Pages) fail it outright. A public
      // GET/HEAD the page could read on its own shouldn't break because the
      // user is logged in: try once more, with the caller's own init (we never
      // write into it), and remember the host. See issue #33.
      const signal = (init && init.signal) || (isRequest(input) ? input.signal : undefined);
      if (!shouldRetryUnsigned({ method, signed: !!signedInit, error, signal })) throw error;
      if (DEBUG) console.log('[Podkey] Signed fetch failed (likely CORS preflight), retrying unsigned');
      const retried = await originalFetch.call(this, input, init);
      unsignedOrigins.add(new URL(href).origin);
      return retried;
    }

    // Handle 401 retry. A body that cannot be sent twice is not retried.
    if (response.status === 401 && body.replayable && retryInput) {
      if (DEBUG) console.log('[Podkey] 401 detected, retrying with NIP-98 auth...');
      try {
        // If the original request followed a redirect, the endpoint that
        // returned 401 is response.url, not the requested url. NIP-98 binds the
        // signature to the `u` tag, so re-sign against the actual final URL.
        const redirectedHref = response.redirected && response.url
          ? resolveTargetUrl(response.url, document.baseURI)
          : null;
        const retryHref = redirectedHref || href;
        const source = body.fromRequest ? retryInput : body.source;
        const token = await requestToken(retryHref, method, { hasBody: body.hasBody, hash: hashOf(source) });
        if (token) {
          const retryInit = withAuthorization(retryInput, init, token);
          let retryResponse;
          if (!isRequest(retryInput)) {
            retryResponse = await originalFetch.call(this, retryHref, retryInit);
          } else if (redirectedHref && redirectedHref !== retryInput.url) {
            retryResponse = await originalFetch.call(this, await requestForUrl(redirectedHref, retryInput, retryInit));
          } else {
            retryResponse = await originalFetch.call(this, retryInput, retryInit);
          }
          if (DEBUG) console.log('[Podkey] NIP-98 retry status:', retryResponse.status);
          return retryResponse;
        }
      } catch (error) {
        console.error('[Podkey] Error in 401 retry:', error);
      }
    }

    return response;
  };

  // Per-XHR bookkeeping, replaced by every open(). A WeakMap keeps it off the
  // page's object.
  const xhrInfo = new WeakMap();

  XMLHttpRequest.prototype.open = function (method, url) {
    // The async flag is the third argument by position: open(m, u, undefined)
    // picks the five-argument form, where undefined means false (synchronous).
    xhrInfo.set(this, {
      method,
      url,
      async: arguments.length < 3 || !!arguments[2],
      pageAuth: false,
      pending: false,
      cancelled: false
    });
    return originalXHROpen.apply(this, arguments);
  };

  // Track page-set Authorization on XHR so we don't overwrite it in send().
  // setRequestHeader auto-merges values per the XHR spec, but a merged
  // "DPoP xxx, Nostr yyy" still confuses servers that branch on scheme.
  XMLHttpRequest.prototype.setRequestHeader = function (name) {
    const info = xhrInfo.get(this);
    if (info && typeof name === 'string' && name.toLowerCase() === 'authorization') info.pageAuth = true;
    return originalXHRSetRequestHeader.apply(this, arguments);
  };

  // abort() before our deferred send is otherwise a no-op on an opened XHR,
  // and the request would still go out afterwards.
  XMLHttpRequest.prototype.abort = function () {
    const info = xhrInfo.get(this);
    const waiting = !!(info && info.pending && !info.cancelled);
    if (info) info.cancelled = true;
    const result = originalXHRAbort.apply(this, arguments);
    // The page has called send(), so it expects what abort() does after a
    // send; the native abort sees an unsent request and fires nothing.
    if (waiting) {
      this.dispatchEvent(new ProgressEvent('abort'));
      this.dispatchEvent(new ProgressEvent('loadend'));
    }
    return result;
  };

  // send() must stay synchronous for the cases where it can: synchronous XHR
  // returns only after the response, and signing needs a round trip, so it is
  // never signed. Asynchronous XHR defers the native send until the answer is
  // in, and returns undefined like the native send.
  XMLHttpRequest.prototype.send = function (body) {
    const info = xhrInfo.get(this);
    if (info && info.pending) {
      throw new DOMException('The object is in an invalid state.', 'InvalidStateError');
    }
    if (!info || !info.async || info.pageAuth || this.readyState !== 1) {
      return originalXHRSend.call(this, body);
    }
    const href = resolveTargetUrl(info.url, document.baseURI);
    if (!href) return originalXHRSend.call(this, body);
    const origin = new URL(href).origin;
    // Signing off or host known to refuse it: straight to the native send.
    if (state && !state.nip98) noticeOnce(origin);
    if (unsignedOrigins.has(origin) || (state && !state.nip98)) {
      return originalXHRSend.call(this, body);
    }

    const xhr = this;
    info.pending = true;
    requestToken(href, info.method, { hasBody: isHashableBody(body), hash: () => bodyToHashHex(body) })
      .catch((error) => {
        console.error('[Podkey] Error adding NIP-98 auth to XHR:', error);
        return null;
      })
      .then((token) => {
        info.pending = false;
        // The page aborted or re-opened it while we waited, or set its own auth.
        if (info.cancelled || xhrInfo.get(xhr) !== info || xhr.readyState !== 1) return;
        let signed = false;
        if (token && !info.pageAuth) {
          try {
            originalXHRSetRequestHeader.call(xhr, 'Authorization', token);
            signed = true;
          } catch { /* state changed under us: send as is */ }
        }
        // A signed cross-origin GET/HEAD that dies with a network error before
        // any response is most likely a refused preflight (#33): the page sees
        // this failure, but later requests to that host go unsigned.
        if (signed && /^(GET|HEAD)$/i.test(info.method || 'GET') && origin !== window.location.origin) {
          xhr.addEventListener('error', () => unsignedOrigins.add(origin), { once: true });
        }
        try {
          originalXHRSend.call(xhr, body);
        } catch { /* aborted or re-opened in the meantime */ }
      });
    return undefined;
  };

  // If the content-script bridge reports the extension context is gone (the
  // extension was reloaded/updated while this page stayed open), stop
  // intercepting and restore the native network APIs. Without this we keep
  // round-tripping a CustomEvent per request to a dead extension. A tab reload
  // re-injects a fresh interceptor bound to the live extension.
  window.addEventListener('podkey-nip98-disable', function restoreNative () {
    window.removeEventListener('podkey-nip98-disable', restoreNative);
    window.removeEventListener('podkey-state', onState);
    window.fetch = originalFetch;
    XMLHttpRequest.prototype.open = originalXHROpen;
    XMLHttpRequest.prototype.send = originalXHRSend;
    XMLHttpRequest.prototype.abort = originalXHRAbort;
    XMLHttpRequest.prototype.setRequestHeader = originalXHRSetRequestHeader;
    if (DEBUG) console.log('[Podkey] Context invalidated — native fetch/XHR restored');
  });

  if (DEBUG) console.log('[Podkey] NIP-98 interceptor injected into page context');
})();
