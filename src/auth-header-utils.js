/**
 * Utility: detect whether a fetch-options / headers shape already carries
 * an Authorization header. Podkey's interceptors must not overwrite an
 * Authorization header the page already set (e.g., Solid-OIDC DPoP),
 * otherwise the request ends up authenticated as Podkey's NIP-98 identity
 * and ACLs reject the real user (see issue #5).
 *
 * Handles all three shapes `options.headers` can take per the fetch spec:
 *   - `Headers` instance
 *   - plain object { 'Authorization': '...' }
 *   - array of [name, value] tuples
 */
export function hasAuthorizationHeader (headers) {
  if (!headers) return false;

  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.has('authorization');
  }

  if (Array.isArray(headers)) {
    return headers.some((entry) =>
      Array.isArray(entry) && typeof entry[0] === 'string' &&
      entry[0].toLowerCase() === 'authorization'
    );
  }

  if (typeof headers === 'object') {
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === 'authorization') return true;
    }
  }

  return false;
}

/**
 * Detect whether a `fetch(input, init)` call already carries an Authorization
 * header anywhere — either on `init.headers` or on the input when it is a
 * `Request` object.
 *
 * Per the fetch spec, when `input` is a `Request` and `init.headers` is
 * supplied, `init.headers` overrides the Request's headers entirely.
 * Therefore `init.headers` is authoritative when present, and
 * `input.headers` is only consulted when `init.headers` is absent. An explicit
 * `headers: undefined` is absent too: the fetch spec reads it as not supplied,
 * so a Request's own Authorization still counts (#5).
 */
export function fetchCallHasAuthorization (input, init) {
  if (init && init.headers !== undefined) {
    return hasAuthorizationHeader(init.headers);
  }
  if (typeof Request !== 'undefined' && input instanceof Request) {
    return hasAuthorizationHeader(input.headers);
  }
  return false;
}

/**
 * Extract `{ url, method, body }` from a `fetch(input, init)` call so
 * downstream signers (NIP-98) see the actual URL/method regardless of
 * whether the caller used `fetch(url, init)` or `fetch(new Request(...))`.
 *
 * Per the fetch spec, when input is a Request and init supplies a method,
 * init's method wins. Body is read from init when provided; we do not read
 * from Request.body here because that consumes the stream — callers that
 * need body-hashing for Request inputs should clone before signing.
 */
export function normalizeFetchCall (input, init) {
  if (typeof Request !== 'undefined' && input instanceof Request) {
    return {
      url: input.url,
      method: init?.method || input.method || 'GET',
      body: init?.body
    };
  }
  return {
    url: typeof input === 'string' ? input : String(input),
    method: init?.method || 'GET',
    body: init?.body
  };
}

/**
 * A copy of `init` that carries `Authorization: value`, built without writing
 * to the caller's `init` or to its headers (#5, #35): the page may reuse the
 * same headers object for its next request. The headers are copied into a new
 * `Headers`, seeded from `init.headers` when supplied and otherwise from a
 * `Request` input, because `init.headers` replaces a Request's own headers
 * outright and would otherwise drop its `Accept`, `Content-Type` and
 * `If-Match`. `Headers#set` replaces any existing Authorization whatever its
 * case, so the 401 retry never sends "DPoP ..., Nostr ...".
 * Throws (TypeError) when the caller's headers are not a valid header init.
 */
export function withAuthorization (input, init, value) {
  const out = { ...init };
  const seed = init && init.headers !== undefined
    ? init.headers
    : (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined);
  const headers = new Headers(seed);
  headers.set('Authorization', value);
  out.headers = headers;
  return out;
}

/**
 * Absolute form of a request target for NIP-98's `u` tag: resolved against
 * `base` (the page's document.baseURI), fragment stripped (a fragment never
 * reaches the server), `.href` returned. null for anything that is not an
 * http(s) URL, which Podkey never signs for.
 */
export function resolveTargetUrl (raw, base) {
  try {
    const url = new URL(String(raw), base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    url.hash = '';
    return url.href;
  } catch {
    return null;
  }
}

/**
 * Should a fetch that failed outright be tried again without Podkey's
 * NIP-98 header (#33)? Adding `Authorization` makes a cross-origin request
 * "non-simple", so the browser sends a CORS preflight first. Static hosts
 * such as GitHub Pages don't answer preflights, and the fetch rejects with a
 * TypeError before any response, so a public file the page could read
 * becomes unreadable once the user is logged in.
 *
 * Only retry when all of these hold:
 *   - Podkey added the header itself (never when the page set its own auth)
 *   - the method is GET or HEAD (safe to repeat, no body to resend)
 *   - the failure is a TypeError (network/CORS), not an abort
 * Checks the error by name, not `instanceof`, so it holds across realms.
 */
export function shouldRetryUnsigned ({ method, signed, error, signal }) {
  if (!signed) return false;
  if (!/^(GET|HEAD)$/i.test(method || 'GET')) return false;
  if (signal && signal.aborted) return false;
  return !!error && error.name === 'TypeError';
}
