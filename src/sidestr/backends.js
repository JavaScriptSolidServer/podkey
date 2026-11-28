/**
 * Podkey - the engine's SHA-256 and BIP 340 / ECDSA verification, from @noble
 *
 * The vendored sidestr engine carries its own pure-JS SHA-256 (which computes
 * the digest the key signs) and its own Schnorr verifier. It lets a caller
 * supply replacements (setSha256Backend, setVerifyBackend); Podkey supplies the
 * audited @noble implementations it already signs with, so the digest and the
 * verification never rest on hand-written crypto.
 */

import { sha256 } from '@noble/hashes/sha256';
import * as secp from '@noble/secp256k1';

// noble v3's synchronous schnorr and ecdsa verify need a hash supplied (crypto.js sets the same)
secp.hashes.sha256 = sha256;

const hex32 = (n) => n.toString(16).padStart(64, '0');
const fromHex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));

/** SHA-256 of bytes, as the engine's setSha256Backend wants it. */
export const nobleSha256 = (data) => sha256(data);

/** BIP 340 verification, in the engine's argument order (message, signature, x-only key). */
export function nobleSchnorrVerify (msg32, sig64, pubkey32) {
  try { return secp.schnorr.verify(sig64, msg32, pubkey32); } catch { return false; }
}

/**
 * ECDSA verification over a 32-byte hash. The engine hands over parsed
 * { r, s } and an affine [x, y] key, and accepts high-S signatures as the
 * consensus rules do, so neither prehashing nor low-S is enforced here.
 */
export function nobleEcdsaVerify (msgHash, { r, s }, [x, y]) {
  try {
    return secp.verify(fromHex(hex32(r) + hex32(s)), msgHash, fromHex(`04${hex32(x)}${hex32(y)}`), { prehash: false, lowS: false });
  } catch { return false; }
}

/** The default set, as loadLib takes it. */
export const NOBLE_BACKENDS = { sha256: nobleSha256, schnorrVerify: nobleSchnorrVerify, ecdsaVerify: nobleEcdsaVerify };
