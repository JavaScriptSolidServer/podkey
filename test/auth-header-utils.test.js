import { describe, it } from 'node:test';
import assert from 'node:assert';
import {
  hasAuthorizationHeader,
  fetchCallHasAuthorization,
  withAuthorization,
  resolveTargetUrl,
  normalizeFetchCall
} from '../src/auth-header-utils.js';

describe('hasAuthorizationHeader (#5)', () => {
  it('returns false for undefined / empty', () => {
    assert.strictEqual(hasAuthorizationHeader(undefined), false);
    assert.strictEqual(hasAuthorizationHeader(null), false);
    assert.strictEqual(hasAuthorizationHeader({}), false);
  });

  it('detects plain-object Authorization (exact case)', () => {
    assert.strictEqual(hasAuthorizationHeader({ Authorization: 'DPoP xxx' }), true);
  });

  it('detects plain-object authorization case-insensitively', () => {
    assert.strictEqual(hasAuthorizationHeader({ authorization: 'DPoP xxx' }), true);
    assert.strictEqual(hasAuthorizationHeader({ AUTHORIZATION: 'DPoP xxx' }), true);
    assert.strictEqual(hasAuthorizationHeader({ aUtHoRiZaTiOn: 'DPoP xxx' }), true);
  });

  it('returns false when plain object has unrelated headers', () => {
    assert.strictEqual(
      hasAuthorizationHeader({ 'Content-Type': 'application/json', 'X-Foo': 'bar' }),
      false
    );
  });

  it('detects Headers instance (case-insensitive per spec)', () => {
    const h = new Headers();
    h.set('Authorization', 'DPoP xxx');
    assert.strictEqual(hasAuthorizationHeader(h), true);
    assert.strictEqual(hasAuthorizationHeader(new Headers()), false);
  });

  it('detects array-of-tuples shape', () => {
    assert.strictEqual(
      hasAuthorizationHeader([['Content-Type', 'application/json'], ['authorization', 'Bearer x']]),
      true
    );
    assert.strictEqual(
      hasAuthorizationHeader([['Content-Type', 'application/json']]),
      false
    );
  });

  it('does not false-positive on header names that merely contain "authorization"', () => {
    assert.strictEqual(
      hasAuthorizationHeader({ 'X-Authorization-Source': 'podkey' }),
      false
    );
  });
});

describe('fetchCallHasAuthorization (#5)', () => {
  it('treats init.headers === undefined as absent, so a Request\'s own Authorization counts', () => {
    const req = new Request('https://x.test/', { headers: { Authorization: 'DPoP x' } });
    assert.strictEqual(fetchCallHasAuthorization(req, { headers: undefined }), true);
    assert.strictEqual(fetchCallHasAuthorization(new Request('https://x.test/'), { headers: undefined }), false);
  });

  it('returns false for fetch(url) with no init', () => {
    assert.strictEqual(fetchCallHasAuthorization('https://x.test/', undefined), false);
  });

  it('returns true when init.headers carries Authorization', () => {
    assert.strictEqual(
      fetchCallHasAuthorization('https://x.test/', { headers: { Authorization: 'DPoP x' } }),
      true
    );
  });

  it('returns true when a Request input carries Authorization (no init override)', () => {
    const req = new Request('https://x.test/', {
      headers: { Authorization: 'DPoP x' }
    });
    assert.strictEqual(fetchCallHasAuthorization(req, undefined), true);
  });

  it('returns false for a Request input without Authorization', () => {
    const req = new Request('https://x.test/');
    assert.strictEqual(fetchCallHasAuthorization(req, undefined), false);
  });

  it('init.headers overrides Request.headers (no false positive from Request)', () => {
    // Per fetch spec, init.headers completely replaces Request.headers.
    // If Request had auth but init supplies its own (non-auth) headers,
    // the effective request has NO auth and we must NOT skip injection.
    const req = new Request('https://x.test/', {
      headers: { Authorization: 'DPoP old' }
    });
    assert.strictEqual(
      fetchCallHasAuthorization(req, { headers: { 'Content-Type': 'application/json' } }),
      false
    );
  });

  it('init.headers with Authorization is detected even when Request has none', () => {
    const req = new Request('https://x.test/');
    assert.strictEqual(
      fetchCallHasAuthorization(req, { headers: { Authorization: 'DPoP new' } }),
      true
    );
  });
});

describe('withAuthorization (#5, #35)', () => {
  it('returns a copy with a Headers carrying the token', () => {
    const out = withAuthorization('https://x.test/', { method: 'PUT', headers: { 'Content-Type': 'application/json' } }, 'Nostr xyz');
    assert.ok(out.headers instanceof Headers);
    assert.strictEqual(out.headers.get('authorization'), 'Nostr xyz');
    assert.strictEqual(out.headers.get('content-type'), 'application/json');
    assert.strictEqual(out.method, 'PUT');
  });

  it('works with no init at all', () => {
    assert.strictEqual(withAuthorization('https://x.test/', undefined, 'Nostr xyz').headers.get('authorization'), 'Nostr xyz');
  });

  it('never writes into the caller\'s init or headers (plain, Headers, tuples)', () => {
    const plain = { authorization: 'DPoP original', Accept: 'a' };
    const init = { headers: plain };
    withAuthorization('https://x.test/', init, 'Nostr xyz');
    assert.deepStrictEqual(plain, { authorization: 'DPoP original', Accept: 'a' });
    assert.strictEqual(init.headers, plain);

    const h = new Headers({ Accept: 'a' });
    withAuthorization('https://x.test/', { headers: h }, 'Nostr xyz');
    assert.strictEqual(h.has('authorization'), false);

    const tuples = [['Accept', 'a']];
    withAuthorization('https://x.test/', { headers: tuples }, 'Nostr xyz');
    assert.deepStrictEqual(tuples, [['Accept', 'a']]);
  });

  it('replaces an existing Authorization across casings (no comma-merge)', () => {
    const out = withAuthorization('https://x.test/', { headers: { authorization: 'DPoP original' } }, 'Nostr replacement');
    assert.strictEqual(out.headers.get('authorization'), 'Nostr replacement');
  });

  it('seeds from a Request input\'s own headers when init has none', () => {
    const req = new Request('https://x.test/', { headers: { Accept: 'text/turtle', 'If-Match': '"v1"' } });
    for (const init of [undefined, {}, { headers: undefined }]) {
      const out = withAuthorization(req, init, 'Nostr xyz');
      assert.strictEqual(out.headers.get('accept'), 'text/turtle');
      assert.strictEqual(out.headers.get('if-match'), '"v1"');
      assert.strictEqual(out.headers.get('authorization'), 'Nostr xyz');
    }
  });

  it('init.headers replaces a Request\'s headers outright, as fetch does', () => {
    const req = new Request('https://x.test/', { headers: { Accept: 'text/turtle' } });
    const out = withAuthorization(req, { headers: { 'X-A': '1' } }, 'Nostr xyz');
    assert.strictEqual(out.headers.has('accept'), false);
    assert.strictEqual(out.headers.get('x-a'), '1');
  });
});

describe('resolveTargetUrl (#35)', () => {
  it('resolves relative URLs against the base and strips the fragment', () => {
    assert.strictEqual(resolveTargetUrl('/profile/card#me', 'https://pod.test/dir/page'), 'https://pod.test/profile/card');
    assert.strictEqual(resolveTargetUrl('x?q=1#f', 'https://pod.test/dir/page'), 'https://pod.test/dir/x?q=1');
  });

  it('accepts URL objects and absolute URLs', () => {
    assert.strictEqual(resolveTargetUrl(new URL('https://a.test/b#c'), 'https://z.test/'), 'https://a.test/b');
  });

  it('returns null for non-http(s) and unparsable targets', () => {
    assert.strictEqual(resolveTargetUrl('data:text/plain,x', 'https://z.test/'), null);
    assert.strictEqual(resolveTargetUrl('blob:https://z.test/1', 'https://z.test/'), null);
    assert.strictEqual(resolveTargetUrl('http://', 'https://z.test/'), null);
  });
});

describe('normalizeFetchCall (#5)', () => {
  it('extracts url/method from a string input and init', () => {
    const n = normalizeFetchCall('https://x.test/a', { method: 'PUT', body: 'hello' });
    assert.strictEqual(n.url, 'https://x.test/a');
    assert.strictEqual(n.method, 'PUT');
    assert.strictEqual(n.body, 'hello');
  });

  it('defaults method to GET when init omits it', () => {
    const n = normalizeFetchCall('https://x.test/', undefined);
    assert.strictEqual(n.method, 'GET');
  });

  it('extracts url/method from a Request input (not "[object Request]")', () => {
    const req = new Request('https://x.test/b', { method: 'POST' });
    const n = normalizeFetchCall(req, undefined);
    assert.strictEqual(n.url, 'https://x.test/b');
    assert.strictEqual(n.method, 'POST');
  });

  it('init method overrides Request method when both present (per fetch spec)', () => {
    const req = new Request('https://x.test/b', { method: 'POST' });
    const n = normalizeFetchCall(req, { method: 'PUT' });
    assert.strictEqual(n.method, 'PUT');
  });
});
