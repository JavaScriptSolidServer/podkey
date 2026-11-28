import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluatePassphrasePair,
  evaluatePrivateKeyInput,
  extractWebOrigin,
  formatIdentity
} from '../popup/popup-helpers.js';
import { hexToNsec, hexToNpub } from '../src/keyformat.js';

const SAMPLE_PUB = '3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d';
const SAMPLE_PRIV = '0000000000000000000000000000000000000000000000000000000000000001';

describe('formatIdentity', () => {
  it('defaults to 64-char hex Nostr pubkey and also formats npub and did:nostr', () => {
    const def = formatIdentity(SAMPLE_PUB.toUpperCase());
    assert.equal(def.value, SAMPLE_PUB);
    assert.equal(def.copyLabel, 'Copy public key');

    const hex = formatIdentity(SAMPLE_PUB.toUpperCase(), 'hex');
    assert.equal(hex.value, SAMPLE_PUB);
    assert.equal(hex.copyLabel, 'Copy public key');

    const npub = formatIdentity(SAMPLE_PUB, 'npub');
    assert.equal(npub.value, hexToNpub(SAMPLE_PUB));
    assert.equal(npub.copyLabel, 'Copy npub');

    const did = formatIdentity(SAMPLE_PUB, 'did');
    assert.equal(did.value, `did:nostr:${SAMPLE_PUB}`);
    assert.equal(did.copyLabel, 'Copy DID');
  });

  it('returns empty string for invalid public key input', () => {
    assert.deepEqual(formatIdentity('not-hex', 'hex'), { value: '', copyLabel: 'Copy public key' });
  });
});

describe('evaluatePassphrasePair', () => {
  it('rejects passphrases shorter than 8 characters', () => {
    const res = evaluatePassphrasePair('short', 'short');
    assert.equal(res.lengthOk, false);
    assert.equal(res.valid, false);
    assert.match(res.error, /at least 8 characters/);
  });

  it('rejects mismatched passphrases', () => {
    const res = evaluatePassphrasePair('correcthorse', 'differenthorse');
    assert.equal(res.lengthOk, true);
    assert.equal(res.matchOk, false);
    assert.equal(res.valid, false);
    assert.match(res.error, /do not match/);
  });

  it('accepts matching passphrases >= 8 characters', () => {
    const res = evaluatePassphrasePair('correcthorse', 'correcthorse');
    assert.deepEqual(res, { lengthOk: true, matchOk: true, valid: true, error: null });
  });
});

describe('evaluatePrivateKeyInput', () => {
  it('accepts valid 64-char hex and nsec1 keys', () => {
    assert.deepEqual(evaluatePrivateKeyInput(SAMPLE_PRIV), { valid: true, format: 'hex', error: null });
    assert.deepEqual(evaluatePrivateKeyInput(hexToNsec(SAMPLE_PRIV)), { valid: true, format: 'nsec', error: null });
  });

  it('rejects empty or malformed keys with actionable messages', () => {
    assert.equal(evaluatePrivateKeyInput('   ').valid, false);
    assert.equal(evaluatePrivateKeyInput('nsec1invalid').valid, false);
    assert.equal(evaluatePrivateKeyInput('deadbeef').valid, false);
  });
});

describe('extractWebOrigin', () => {
  it('extracts origin from http/https URLs', () => {
    assert.equal(extractWebOrigin('https://nostr.example/path?q=1'), 'https://nostr.example');
    assert.equal(extractWebOrigin('http://localhost:3000/app'), 'http://localhost:3000');
  });

  it('ignores non-web URLs (chrome://, chrome-extension://, invalid)', () => {
    assert.equal(extractWebOrigin('chrome://extensions'), null);
    assert.equal(extractWebOrigin('chrome-extension://abc/popup/popup.html'), null);
    assert.equal(extractWebOrigin(''), null);
    assert.equal(extractWebOrigin(undefined), null);
  });
});

describe('evaluatePassphrasePair length rule', () => {
  it('counts code points, so four emoji are too short and eight pass', () => {
    assert.equal(evaluatePassphrasePair('😀😀😀😀', '😀😀😀😀').lengthOk, false);
    assert.equal(evaluatePassphrasePair('😀'.repeat(8), '😀'.repeat(8)).valid, true);
  });
});
