/**
 * Pure formatting and validation helpers for the Podkey popup UI.
 * Kept DOM- and chrome-free so Node tests can verify every edge case directly.
 */

import { hexToNpub, normalizeSecretKeyToHex } from '../src/keyformat.js';
import { passphraseLength } from '../src/vault.js';

export const MIN_PASSPHRASE_LENGTH = 8;

/**
 * Format a 64-char hex public key in the requested display format.
 * Defaults to raw 64-char hex Nostr pubkey while also supporting npub and did:nostr.
 * @param {string} publicKeyHex
 * @param {'hex'|'npub'|'did'} format
 * @returns {{ value: string, copyLabel: string }}
 */
export function formatIdentity (publicKeyHex, format = 'hex') {
  if (typeof publicKeyHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(publicKeyHex)) {
    return { value: '', copyLabel: 'Copy public key' };
  }
  const hex = publicKeyHex.toLowerCase();
  if (format === 'did') {
    return { value: `did:nostr:${hex}`, copyLabel: 'Copy DID' };
  }
  if (format === 'npub') {
    return { value: hexToNpub(hex), copyLabel: 'Copy npub' };
  }
  return { value: hex, copyLabel: 'Copy public key' };
}

/**
 * Evaluate a passphrase + confirmation pair for inline UI feedback.
 * @param {string} passphrase
 * @param {string} confirm
 * @returns {{ lengthOk: boolean, matchOk: boolean, valid: boolean, error: string|null }}
 */
export function evaluatePassphrasePair (passphrase = '', confirm = '') {
  const lengthOk = passphraseLength(passphrase) >= MIN_PASSPHRASE_LENGTH;
  const matchOk = passphrase.length > 0 && passphrase === confirm;
  let error = null;
  if (!lengthOk) {
    error = `Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`;
  } else if (!matchOk) {
    error = 'Passphrases do not match.';
  }
  return { lengthOk, matchOk, valid: lengthOk && matchOk, error };
}

/**
 * Validate a pasted private key (64-char hex or NIP-19 nsec1…) without throwing.
 * @param {string} raw
 * @returns {{ valid: boolean, format: 'hex'|'nsec'|null, error: string|null }}
 */
export function evaluatePrivateKeyInput (raw = '') {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed) {
    return { valid: false, format: null, error: 'Enter your nsec or 64-character hex private key.' };
  }
  try {
    normalizeSecretKeyToHex(trimmed);
    const format = /^nsec1/i.test(trimmed) ? 'nsec' : 'hex';
    return { valid: true, format, error: null };
  } catch {
    return { valid: false, format: null, error: 'Key must be a valid nsec1… or 64-character hex private key.' };
  }
}

/**
 * Extract an HTTP(S) origin from a browser tab URL, or null for internal/non-web pages.
 * @param {string|undefined} tabUrl
 * @returns {string|null}
 */
export function extractWebOrigin (tabUrl) {
  if (typeof tabUrl !== 'string' || !tabUrl) return null;
  try {
    const parsed = new URL(tabUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

// ── Flows with injected dependencies ────────────────────────────────────────
// popup.js wires the DOM; the logic below takes `send` (chrome.runtime
// .sendMessage), `storage` (chrome.storage.local) and similar as arguments so
// node tests can drive every failure path with stubs.

/**
 * Finish a passkey-derived identity: persist the passkey config, then hand the
 * key to the worker. Any failure after the config is written, whether the
 * worker answers with an error or the message rejects, removes the config again
 * so no half-set-up passkey is left behind.
 * @param {{ privateKey: string, config: object }} pending
 * @param {{ send: Function, storage: object, configKey: string }} deps
 * @returns {Promise<object>} the worker's keypair status
 */
export async function finishDerivedIdentity (pending, { send, storage, configKey }) {
  await storage.set({ [configKey]: pending.config });
  try {
    const response = await send({ type: 'SET_SESSION_KEY', privateKey: pending.privateKey });
    if (!response || response.error) throw new Error(response?.error || 'Podkey did not respond');
    return response;
  } catch (error) {
    await storage.remove([configKey]);
    throw error;
  }
}

/**
 * Seal an unlocked key under a passkey. The wrap is opened again with the same
 * PRF output before anything is written, so a wrap that could not unlock is
 * never stored; the config is the last step, and a failed write leaves any
 * earlier passkey untouched.
 * @param {string} privateKey
 * @param {{ credentialId: string, transports: string[], prfOutput: Uint8Array, prfSalt: Uint8Array }} passkey
 * @param {{ storage: object, configKey: string, wrap: Function, unwrap: Function, encode: Function }} deps
 */
export async function storeWrappedPasskey (privateKey, passkey, { storage, configKey, wrap, unwrap, encode }) {
  const wrapped = await wrap(privateKey, passkey.prfOutput);
  if ((await unwrap(wrapped, passkey.prfOutput)) !== privateKey) {
    throw new Error('The passkey wrap did not verify, so it was not saved');
  }
  await storage.set({ [configKey]: {
    v: 1,
    mode: 'wrapped',
    credentialId: passkey.credentialId,
    transports: passkey.transports,
    prfSalt: encode(passkey.prfSalt),
    wrapped
  } });
}

/**
 * Gate the export screen on the passphrase. The worker decrypts the vault; the
 * key is only read from the session once that has said yes.
 * @param {string} passphrase
 * @param {{ send: Function, readSessionKey: Function }} deps
 * @returns {Promise<string>} the 64-char hex private key
 */
export async function unlockForExport (passphrase, { send, readSessionKey }) {
  if (!passphrase) throw new Error('Enter your passphrase to export your key.');
  const verdict = await send({ type: 'VERIFY_PASSPHRASE', passphrase });
  if (!verdict || verdict.ok !== true) throw new Error('Incorrect passphrase.');
  const key = await readSessionKey();
  if (!key) throw new Error('Podkey is locked. Unlock your key first to export a backup.');
  return key;
}

/**
 * Seal the legacy plaintext key under a new passphrase (the new-passphrase
 * rule applies). The worker verifies the read-back and deletes the plaintext.
 * @param {string} pass
 * @param {string} confirm
 * @param {{ send: Function }} deps
 * @returns {Promise<object>} the keypair status
 */
export async function sealLegacy (pass, confirm, { send }) {
  const check = evaluatePassphrasePair(pass, confirm);
  if (!check.valid) throw new Error(check.error);
  const response = await send({ type: 'SEAL_LEGACY_KEY', passphrase: pass });
  if (!response || response.error) throw new Error(response?.error || 'Podkey did not respond');
  return response;
}

/**
 * Read the plaintext key an older Podkey left behind, for the export offered
 * before sealing. The only place the popup reads it; there is no worker call
 * for it, and export of any other key goes through the passphrase gate.
 * @param {object} storage chrome.storage.local
 * @returns {Promise<string|null>}
 */
export async function readLegacyKey (storage) {
  const { podkey_private_key: key } = await storage.get(['podkey_private_key']);
  return typeof key === 'string' && /^[0-9a-fA-F]{64}$/.test(key) ? key : null;
}

/**
 * What the active-tab strip shows for one site.
 * @param {{ trusted: boolean, disabled: boolean }|undefined} state GET_SITE_STATE answer
 * @returns {{ trusted: boolean, disabled: boolean, stateText: string, showTrust: boolean, showRevoke: boolean }}
 */
export function describeSite (state) {
  const trusted = state?.trusted === true;
  const disabled = state?.disabled === true;
  return {
    trusted,
    disabled,
    stateText: disabled ? 'Off on this site' : trusted ? 'Trusted' : 'Not trusted',
    showTrust: !trusted && !disabled,
    showRevoke: trusted
  };
}

/**
 * Read a site's state from the worker, which owns it.
 * @param {string} origin
 * @param {{ send: Function }} deps
 */
export async function loadSiteState (origin, { send }) {
  return describeSite(await send({ type: 'GET_SITE_STATE', origin }));
}

/**
 * Change one site setting through the worker.
 * @param {'trust'|'revoke'|'disable'|'enable'} action
 * @param {string} origin
 * @param {{ send: Function }} deps
 */
export async function changeSite (action, origin, { send }) {
  const message = {
    trust: { type: 'SET_SITE_TRUSTED', origin, trusted: true },
    revoke: { type: 'SET_SITE_TRUSTED', origin, trusted: false },
    disable: { type: 'SET_SITE_DISABLED', origin, disabled: true },
    enable: { type: 'SET_SITE_DISABLED', origin, disabled: false }
  }[action];
  if (!message) throw new Error(`Unknown site action: ${action}`);
  const response = await send(message);
  if (!response || response.ok !== true) throw new Error(response?.error || 'Podkey could not change this site');
}
