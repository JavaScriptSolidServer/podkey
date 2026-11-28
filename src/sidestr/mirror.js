/**
 * Podkey - which mirror URLs the spend window may fetch
 *
 * A signer's tip announcement names the mirror that serves the chain, and the
 * window fetches it with the extension's all-sites permission. An announcement
 * is untrusted input, so a mirror must be https and must not point into the
 * person's own machine or network: loopback, private, link-local and similar
 * ranges, `localhost` and `.local` names, and credentials in the URL.
 *
 * Not covered here: a public name that resolves to a private address, and a
 * redirect from a public host to a private one. Both need the fetch layer
 * (see the report).
 */

import { SpendError } from './request.js';

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function privateV4 (a, b, c) {
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 198 && (b === 18 || b === 19));
}

/** The eight 16-bit groups of an IPv6 literal as `new URL` normalises it (no brackets), or null. */
function groups6 (host) {
  let h = host;
  const tail = /:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
  if (tail) { // a dotted tail is only left by hosts URL did not normalise: read it as two groups
    const p = tail[1].split('.').map(Number);
    h = `${h.slice(0, -tail[1].length)}${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const all = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...rest].map((g) => parseInt(g, 16));
  return all.length === 8 && all.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? all : null;
}

function privateV6 (g) {
  const v4 = (hi, lo) => privateV4(hi >> 8, hi & 255, lo >> 8);
  if (g.slice(0, 5).every((x) => x === 0)) {
    if (g[5] === 0xffff) return v4(g[6], g[7]); // ::ffff:a.b.c.d
    if (g[5] === 0) return (g[6] === 0 && g[7] <= 1) || v4(g[6], g[7]); // ::, ::1, ::a.b.c.d
  }
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4(g[6], g[7]); // NAT64
  if (g[0] === 0x2002) return v4(g[1], g[2]); // 6to4
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00 || g[0] === 0 || (g[0] === 0x2001 && g[1] === 0xdb8);
}

/** Throws a SpendError unless `url` is an https mirror on a public host. Returns the URL without a trailing slash. */
export function checkMirrorUrl (url) {
  const refuse = (why) => new SpendError('unavailable', `Podkey will not use ${String(url).slice(0, 80)} as a mirror: ${why}`);
  let u;
  try { u = new URL(String(url)); } catch { throw refuse('it is not a URL'); }
  if (u.protocol !== 'https:') throw refuse('mirrors must use https');
  if (u.username || u.password) throw refuse('it carries credentials');
  const host = u.hostname.toLowerCase().replace(/\.+$/, '');
  if (!host) throw refuse('it has no host');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) throw refuse('it is on this machine or network');
  if (host.startsWith('[')) {
    const g = groups6(host.slice(1, -1));
    if (!g || privateV6(g)) throw refuse('it is a private or local address');
  } else {
    const m = V4.exec(host);
    if (m && privateV4(Number(m[1]), Number(m[2]), Number(m[3]))) throw refuse('it is a private or local address');
    if (/^[\d.]+$/.test(host) && !m) throw refuse('it is not a usable address'); // a numeric host URL left unnormalised
  }
  return String(url).replace(/\/+$/, '');
}
