/**
 * Podkey - the shape of a sidestr spend request (sidestr/spec proposals/browser-signer.md)
 *
 * Shared by the background service worker, which checks a page's request
 * before opening the spend window, and by the window itself. No imports, so
 * the service worker bundle stays free of the chain engine.
 */

/** Error codes the page sees, per the proposal. */
export const CODES = ['rejected', 'unsupported', 'not-yours', 'invalid', 'unavailable'];

/** An error with one of CODES, for the page. */
export class SpendError extends Error {
  constructor (code, message) {
    super(message);
    this.name = 'SpendError';
    this.code = CODES.includes(code) ? code : 'unavailable';
  }
}

const CHAIN_ID = /^sidestr:[a-z0-9][a-z0-9._-]{0,63}$/;
const HEX = /^(?:[0-9a-f]{2})+$/;
/** The largest transaction a page may ask about, in hex characters (200 kB). */
export const MAX_TX_HEX = 400_000;

/** Check a request's shape before anything is fetched. Throws a SpendError. */
export function checkRequest ({ chain, tx } = {}) {
  if (typeof chain !== 'string' || !CHAIN_ID.test(chain)) throw new SpendError('invalid', 'chain must be a sidestr chain id, such as sidestr:dreamlab');
  if (typeof tx !== 'string') throw new SpendError('invalid', 'tx must be the transaction as hex');
  const hex = tx.trim().toLowerCase();
  if (!hex || hex.length > MAX_TX_HEX || !HEX.test(hex)) throw new SpendError('invalid', 'tx must be the transaction as hex, at most 200 kB');
  return { chain, tx: hex };
}

/**
 * How many inputs a transaction has, read from its hex without the chain
 * engine (the service worker does not load it): a 4-byte version, an optional
 * segwit marker and flag (a legacy transaction cannot have zero inputs, so a
 * 0x00 there is the marker), then the input count as a varint. The spend
 * window recomputes everything itself; this only bounds how many signatures
 * it may later ask for. Throws a SpendError when the count cannot be read.
 */
export function inputCount (txHex) {
  const at = (i) => parseInt(txHex.slice(i * 2, i * 2 + 2), 16);
  let i = 4;
  if (at(4) === 0x00) i = 6;
  const first = at(i);
  let n = first;
  if (first === 0xfd) n = at(i + 1) + at(i + 2) * 256;
  else if (first > 0xfd) throw new SpendError('invalid', 'A transaction with that many inputs cannot be signed');
  if (!Number.isInteger(n) || n < 1) throw new SpendError('invalid', 'A transaction needs inputs');
  return n;
}
