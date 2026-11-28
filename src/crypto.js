/**
 * Podkey - Cryptographic operations for Nostr keys
 * Uses noble-secp256k1 for all crypto operations
 */

import * as secp256k1 from '@noble/secp256k1';
import { schnorr } from '@noble/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

// Set up hash functions for secp256k1 (required in v3+)
// @noble/secp256k1 v3+ requires explicit hash function assignment for sync methods
secp256k1.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp256k1.hashes.sha256 = sha256;

/**
 * Generate a new Nostr keypair
 * @returns {Promise<{privateKey: string, publicKey: string}>} 64-char hex keys
 */
export async function generateKeypair () {
  // Generate random 32-byte private key
  // In @noble/secp256k1 v3.0.0, use randomSecretKey instead of randomPrivateKey
  const privateKeyBytes = secp256k1.utils.randomSecretKey();
  const privateKey = bytesToHex(privateKeyBytes);

  // Derive public key
  const publicKeyBytes = secp256k1.getPublicKey(privateKeyBytes);
  // Remove the 02/03 prefix byte for Nostr format (x-only pubkey)
  const publicKey = bytesToHex(publicKeyBytes.slice(1));

  // Validate: both must be 64-char hex
  if (privateKey.length !== 64 || publicKey.length !== 64) {
    throw new Error('Invalid key generation: keys must be 64-char hex');
  }

  return { privateKey, publicKey };
}

/**
 * Get public key from private key
 * @param {string} privateKeyHex - 64-char hex private key
 * @returns {string} 64-char hex public key
 */
export function getPublicKey (privateKeyHex) {
  validatePrivateKey(privateKeyHex);

  const privateKeyBytes = hexToBytes(privateKeyHex);
  const publicKeyBytes = secp256k1.getPublicKey(privateKeyBytes);

  // Remove prefix byte for Nostr format
  return bytesToHex(publicKeyBytes.slice(1));
}

/**
 * Sign a Nostr event
 * @param {object} event - Unsigned Nostr event
 * @param {string} privateKeyHex - 64-char hex private key
 * @returns {Promise<object>} Signed event with id and sig
 */
export async function signEvent (event, privateKeyHex) {
  validatePrivateKey(privateKeyHex);

  // Get public key first (needed for event hash calculation)
  const pubkey = getPublicKey(privateKeyHex);

  // Calculate event ID (sha256 of serialized event)
  // Must include pubkey in the hash according to NIP-01
  const eventId = getEventHash({ ...event, pubkey });

  // Sign the event ID (must convert hex string to bytes)
  // Use schnorr.sign for Nostr-compatible Schnorr signatures
  const privateKeyBytes = hexToBytes(privateKeyHex);
  const eventIdBytes = hexToBytes(eventId);
  const signatureBytes = schnorr.sign(eventIdBytes, privateKeyBytes);
  const signature = bytesToHex(signatureBytes);

  // Validate signature is 128-char hex (64 bytes)
  if (signature.length !== 128) {
    throw new Error('Invalid signature length');
  }

  // Self-verify before returning: a signature that does not verify against
  // the event id and pubkey indicates a faulty signing path (bad RNG, library
  // regression) and must never be emitted from a key-holder.
  if (!schnorr.verify(signatureBytes, eventIdBytes, hexToBytes(pubkey))) {
    throw new Error('Signature self-verification failed');
  }

  // Ensure all fields are strings (Nostr spec requires this)
  return {
    ...event,
    id: String(eventId),
    pubkey: String(pubkey),
    sig: String(signature)
  };
}

/**
 * BIP 340 signatures over sidestr key-path sighashes.
 *
 * Deliberately NOT a page-facing "sign these 32 bytes" call: a signature over
 * arbitrary bytes is also a signature over any event id. Only the background's
 * SIDESTR_SIGN_DIGESTS path calls this, for digests the spend window computed
 * itself from Podkey's own reading of the chain, once per approved request.
 * Every signature is self-verified before it leaves, as signEvent does.
 * @param {string[]} digestsHex - 64-char hex sighashes
 * @param {string} privateKeyHex - 64-char hex private key
 * @returns {string[]} 128-char hex signatures, in order
 */
export function signSighashes (digestsHex, privateKeyHex) {
  validatePrivateKey(privateKeyHex);
  const privateKeyBytes = hexToBytes(privateKeyHex);
  const pubkeyBytes = hexToBytes(getPublicKey(privateKeyHex));
  return digestsHex.map((digestHex) => {
    if (typeof digestHex !== 'string' || !/^[0-9a-f]{64}$/.test(digestHex)) {
      throw new Error('A sighash is 32 bytes of lowercase hex');
    }
    const digest = hexToBytes(digestHex);
    const signature = schnorr.sign(digest, privateKeyBytes);
    if (!schnorr.verify(signature, digest, pubkeyBytes)) {
      throw new Error('Signature self-verification failed');
    }
    return bytesToHex(signature);
  });
}

/**
 * Verify a signed Nostr event
 * @param {object} event - Signed event
 * @returns {Promise<boolean>} True if signature is valid
 */
export async function verifySignature (event) {
  try {
    const { id, pubkey, sig } = event;

    if (!id || !pubkey || !sig) return false;
    if (pubkey.length !== 64 || sig.length !== 128) return false;

    // Reconstruct full public key with prefix
    const pubkeyBytes = hexToBytes('02' + pubkey);
    const signatureBytes = hexToBytes(sig);
    const messageBytes = hexToBytes(id);

    return schnorr.verify(signatureBytes, messageBytes, pubkeyBytes.slice(1));
  } catch (error) {
    return false;
  }
}

/**
 * Calculate event hash (ID)
 * @param {object} event - Event object
 * @returns {string} 64-char hex event ID
 */
export function getEventHash (event) {
  assertEventFields(event);
  // Serialize event according to NIP-01
  const serialized = JSON.stringify([
    0, // Reserved for future use
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content
  ]);

  const hash = sha256(new TextEncoder().encode(serialized));
  return bytesToHex(hash);
}

/**
 * Refuse any event whose fields are not already the NIP-01 types. JSON.stringify
 * would otherwise coerce (a numeric string for kind, a missing content to ''),
 * and the signed id would then disagree with the event the page holds.
 * @param {object} event
 * @throws {Error} naming the offending field
 */
function assertEventFields (event) {
  if (!event || typeof event !== 'object') throw new Error('Invalid event: not an object');
  if (typeof event.pubkey !== 'string' || !/^[0-9a-f]{64}$/.test(event.pubkey)) {
    throw new Error('Invalid event: pubkey must be 64 lowercase hex characters');
  }
  if (!Number.isSafeInteger(event.created_at) || event.created_at < 0) {
    throw new Error('Invalid event: created_at must be a non-negative integer');
  }
  if (!Number.isInteger(event.kind) || event.kind < 0 || event.kind > 65535) {
    throw new Error('Invalid event: kind must be an integer from 0 to 65535');
  }
  if (!Array.isArray(event.tags) ||
      !event.tags.every(tag => Array.isArray(tag) && tag.every(item => typeof item === 'string'))) {
    throw new Error('Invalid event: tags must be an array of arrays of strings');
  }
  if (typeof event.content !== 'string') throw new Error('Invalid event: content must be a string');
}

/**
 * Validate private key format (64-char hex)
 * @param {string} privateKey - Private key to validate
 * @throws {Error} If invalid
 */
function validatePrivateKey (privateKey) {
  if (typeof privateKey !== 'string') {
    throw new Error('Private key must be a string');
  }

  if (privateKey.length !== 64) {
    throw new Error('Private key must be 64-char hex (32 bytes)');
  }

  if (!/^[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error('Private key must be valid hexadecimal');
  }
}

/**
 * Validate public key format (64-char hex)
 * @param {string} publicKey - Public key to validate
 * @returns {boolean} True if valid
 */
export function isValidPublicKey (publicKey) {
  if (typeof publicKey !== 'string') return false;
  if (publicKey.length !== 64) return false;
  return /^[0-9a-fA-F]{64}$/.test(publicKey);
}
