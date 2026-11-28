/**
 * Test harness: the interceptor exactly as it ships (bundled by esbuild with
 * auth-header-utils.js inlined, in memory) run in a vm sandbox that stands in
 * for a page, with the bridge/worker side stubbed through the same
 * CustomEvents the real bridge uses.
 *
 * The fake network builds a real `new Request(input, init)` for every call, so
 * header replacement and Request bodies behave as they do in a browser, which
 * a stub that reads `init.headers` alone cannot show.
 */

import { build } from 'esbuild';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';

let bundled;
/** The shipped interceptor source, built once per process. */
export async function interceptorSource () {
  bundled ??= (async () => {
    const out = await build({
      entryPoints: [new URL('../../src/nip98-interceptor.js', import.meta.url).pathname],
      bundle: true,
      write: false,
      format: 'iife',
      platform: 'browser',
      target: 'es2020'
    });
    return out.outputFiles[0].text;
  })();
  return bundled;
}

/**
 * XHR stand-in that follows the spec's state rules closely enough to matter.
 * A fresh class per page: the interceptor patches the prototype it is given.
 */
function createFakeXHR () {
  const sends = [];
  class FakeXHR extends EventTarget {
    constructor () {
      super();
      this.readyState = 0;
      this.requestHeaders = {};
      this.sent = false;
    }

    open (method, url, async = true) {
      this.method = method;
      this.url = url;
      this.async = async;
      this.requestHeaders = {};
      this.sent = false;
      this.readyState = 1;
    }

    setRequestHeader (name, value) {
      if (this.readyState !== 1 || this.sent) throw new DOMException('invalid state', 'InvalidStateError');
      this.requestHeaders[name.toLowerCase()] = value;
    }

    send (body) {
      if (this.readyState !== 1 || this.sent) throw new DOMException('invalid state', 'InvalidStateError');
      this.sent = true;
      this.sentBody = body;
      sends.push(this);
    }

    // abort() on an opened XHR whose send flag is unset changes nothing but
    // the flag we record (per spec): a send called afterwards would still go ahead.
    abort () {
      if (this.sent) this.readyState = 0;
      this.aborted = true;
    }
  }
  return { FakeXHR, sends };
}

/**
 * @param {object} [opts]
 * @param {object|null} [opts.state] a 'podkey-state' to deliver up front ({nip98, sidestr})
 * @param {Function} [opts.worker] (detail) => result for each 'podkey-nip98-request';
 *   default: sign everything, asking for the hash of any request that has a body
 * @param {Function} [opts.network] async (request, info) => response-like for each fetch
 * @param {string} [opts.base] document.baseURI
 */
export async function makePage ({ state = { nip98: true, sidestr: false }, worker, network, base = 'https://app.test/dir/page' } = {}) {
  const bus = new EventTarget();
  const requests = [];
  const notices = [];
  const wire = [];
  const defaultWorker = (d) => {
    if (d.hasBody && d.bodyHash === undefined) return { needHash: true };
    return { token: 'Nostr signed' };
  };

  const win = {
    addEventListener: (...a) => bus.addEventListener(...a),
    removeEventListener: (...a) => bus.removeEventListener(...a),
    dispatchEvent: (e) => bus.dispatchEvent(e),
    location: { origin: new URL(base).origin },
    fetch: async (input, init) => {
      // like a browser, resolve a relative URL against the page
      const req = new Request(typeof input === 'string' ? new URL(input, base).href : input, init);
      const info = {
        url: req.url,
        method: req.method,
        headers: Object.fromEntries(req.headers),
        body: req.body ? await req.text() : null
      };
      wire.push(info);
      if (network) return network(req, info, wire.length);
      return { status: 200, redirected: false, url: req.url };
    }
  };

  bus.addEventListener('podkey-nip98-request', (e) => {
    requests.push(e.detail);
    const answer = (worker || defaultWorker)(e.detail);
    if (answer === undefined) return; // the worker never answers
    queueMicrotask(() => bus.dispatchEvent(new CustomEvent('podkey-nip98-response', { detail: { id: e.detail.id, result: answer } })));
  });
  bus.addEventListener('podkey-nip98-notice', (e) => notices.push(e.detail));

  const { FakeXHR, sends } = createFakeXHR();
  const sandbox = {
    window: win,
    document: { baseURI: base },
    XMLHttpRequest: FakeXHR,
    crypto: webcrypto,
    CustomEvent, Headers, Request, Response, URL, DOMException, TextEncoder,
    ProgressEvent: class ProgressEvent extends Event {},
    Blob, URLSearchParams, ArrayBuffer, Uint8Array, Array, Object, ReadableStream, FormData,
    console, setTimeout, clearTimeout
  };
  vm.createContext(sandbox);
  vm.runInContext(await interceptorSource(), sandbox);
  if (state) bus.dispatchEvent(new CustomEvent('podkey-state', { detail: state }));

  return {
    win,
    bus,
    requests,
    notices,
    wire,
    sends,
    fetch: (...a) => win.fetch(...a),
    setState: (s) => bus.dispatchEvent(new CustomEvent('podkey-state', { detail: s })),
    /** A wrapped XHR (the sandbox's prototype is patched); it was sent natively once it appears in `sends`. */
    xhr: () => new FakeXHR()
  };
}

/** Let queued microtasks and the promise chains hanging off them settle. */
export const settle = () => new Promise((resolve) => setTimeout(resolve, 5));
