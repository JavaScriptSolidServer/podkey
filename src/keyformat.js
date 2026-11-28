/**
 * Podkey - private-key input normalisation
 *
 * A user importing an existing key may paste it in either of the two forms that
 * are in the wild: raw 64-char hex, or the NIP-19 `nsec1…` bech32 form that most
 * Nostr apps display. Podkey stores and operates on hex internally, so this
 * module converts either input into canonical lowercase hex at the import
 * boundary. The `nsec` case is handled transparently — the caller does not treat
 * it as an error or nag the user about format.
 *
 * bech32 itself comes from @scure/base (audited, vector-tested) rather than local
 * code. NIP-19 uses the original bech32 checksum (not bech32m).
 */

import { bech32 } from '@scure/base';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

/**
 * Decode an `nsec1…` (NIP-19) private key into 64-char lowercase hex.
 * @param {string} nsec
 * @returns {string} 64-char hex private key
 */
export function nsecToHex (nsec) {
  let decoded;
  try {
    // scure rejects mixed case, bad checksums and bad padding.
    decoded = bech32.decode(nsec);
  } catch {
    throw new Error('Invalid key');
  }
  if (decoded.prefix !== 'nsec') {
    throw new Error('Invalid key');
  }
  const bytes = bech32.fromWords(decoded.words);
  if (bytes.length !== 32) {
    throw new Error('Invalid key');
  }
  return bytesToHex(bytes);
}

/**
 * Encode a 64-char hex private key as its NIP-19 `nsec1…` form — the standard
 * interchange format Nostr apps expect, so an exported backup can be pasted
 * anywhere (including back into Podkey, whose import accepts both forms).
 * @param {string} hex 64-char hex private key
 * @returns {string} nsec1… bech32 string
 */
export function hexToNsec (hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error('Invalid key');
  }
  return bech32.encode('nsec', bech32.toWords(hexToBytes(hex)));
}

/**
 * Encode a 64-char hex x-only public key as its NIP-19 `npub1…` form. The
 * sidestr spend window shows a coin that pays `OP_1 <key>` as the Nostr
 * identity it is, since that is how people know each other.
 * @param {string} hex 64-char hex public key
 * @returns {string} npub1… bech32 string
 */
export function hexToNpub (hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error('Invalid key');
  }
  return bech32.encode('npub', bech32.toWords(hexToBytes(hex)));
}

/**
 * Normalise a pasted private key into canonical 64-char lowercase hex, accepting
 * either raw hex or an `nsec1…` bech32 key. The nsec form is converted inline so
 * an existing-key import "just works" regardless of which form the user pasted.
 * Throws a neutral `Invalid key` on anything that is neither.
 * @param {string} input
 * @returns {string} 64-char hex private key
 */
export function normalizeSecretKeyToHex (input) {
  if (typeof input !== 'string') {
    throw new Error('Invalid key');
  }
  const s = input.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    return s.toLowerCase();
  }
  // Case-insensitive prefix match; bech32Decode enforces the (non-mixed) case
  // rule and checksum. NIP-19 keys are lowercase in practice, but an all-caps
  // paste is still valid bech32, so accept it rather than reject a real key.
  if (/^nsec1[0-9a-z]+$/i.test(s)) {
    return nsecToHex(s);
  }
  throw new Error('Invalid key');
}
