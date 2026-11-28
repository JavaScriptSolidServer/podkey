import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bech32 } from '@scure/base';
import { hexToBytes } from '@noble/hashes/utils';
import { hexToNsec, nsecToHex, normalizeSecretKeyToHex } from '../src/keyformat.js';

// Canonical NIP-19 spec test vector.
const NSEC = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
const HEX = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';
const NPUB = 'npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg';

test('nsecToHex decodes the NIP-19 spec vector', () => {
  assert.equal(nsecToHex(NSEC), HEX);
});

test('normalizeSecretKeyToHex converts nsec -> hex inline', () => {
  assert.equal(normalizeSecretKeyToHex(NSEC), HEX);
});

test('normalizeSecretKeyToHex passes hex through, lowercased', () => {
  assert.equal(normalizeSecretKeyToHex(HEX), HEX);
  assert.equal(normalizeSecretKeyToHex(HEX.toUpperCase()), HEX);
});

test('normalizeSecretKeyToHex trims surrounding whitespace/newlines', () => {
  assert.equal(normalizeSecretKeyToHex(`  ${NSEC}\n`), HEX);
  assert.equal(normalizeSecretKeyToHex(`\t${HEX} `), HEX);
});

test('uppercase nsec is accepted (bech32 is case-insensitive, not mixed)', () => {
  assert.equal(normalizeSecretKeyToHex(NSEC.toUpperCase()), HEX);
});

test('rejects an npub (wrong human-readable part)', () => {
  assert.throws(() => normalizeSecretKeyToHex(NPUB), /Invalid key/);
});

test('rejects a corrupted nsec (bad checksum)', () => {
  const corrupted = NSEC.slice(0, -1) + (NSEC.endsWith('a') ? 'q' : 'a');
  assert.throws(() => nsecToHex(corrupted), /Invalid key/);
});

test('rejects mixed-case bech32', () => {
  const mixed = NSEC.slice(0, 10).toUpperCase() + NSEC.slice(10);
  assert.throws(() => normalizeSecretKeyToHex(mixed), /Invalid key/);
});

test('rejects short hex, long hex, and non-hex junk', () => {
  assert.throws(() => normalizeSecretKeyToHex(HEX.slice(0, 63)), /Invalid key/);
  assert.throws(() => normalizeSecretKeyToHex(HEX + 'ab'), /Invalid key/);
  assert.throws(() => normalizeSecretKeyToHex('not a key'), /Invalid key/);
  assert.throws(() => normalizeSecretKeyToHex(''), /Invalid key/);
});

test('rejects non-string input', () => {
  assert.throws(() => normalizeSecretKeyToHex(null), /Invalid key/);
  assert.throws(() => normalizeSecretKeyToHex(undefined), /Invalid key/);
});

test('hexToNsec encodes the NIP-19 spec vector', () => {
  assert.equal(hexToNsec(HEX), NSEC);
});

test('hexToNsec accepts uppercase hex and round-trips through nsecToHex', () => {
  assert.equal(nsecToHex(hexToNsec(HEX.toUpperCase())), HEX);
});

test('hexToNsec rejects non-hex and wrong-length input', () => {
  assert.throws(() => hexToNsec(HEX.slice(0, 63)), /Invalid key/);
  assert.throws(() => hexToNsec(HEX + '00'), /Invalid key/);
  assert.throws(() => hexToNsec('zz' + HEX.slice(2)), /Invalid key/);
  assert.throws(() => hexToNsec(null), /Invalid key/);
});

test('hexToNpub encodes the NIP-19 test vector', async () => {
  const { hexToNpub } = await import('../src/keyformat.js');
  assert.equal(hexToNpub('3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d'), 'npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6');
});

test('hexToNpub refuses anything but 64 hex characters', async () => {
  const { hexToNpub } = await import('../src/keyformat.js');
  assert.throws(() => hexToNpub('xyz'), /Invalid key/);
});

test('an nsec with a valid checksum but non-zero padding bits is a neutral Invalid key', () => {
  const words = bech32.toWords(hexToBytes('1f2e3d4c5b6a798800112233445566778899aabbccddeeff0011223344556677'));
  words[words.length - 1] |= 1;
  const tampered = bech32.encode('nsec', words);
  assert.throws(() => nsecToHex(tampered), (err) => err.message === 'Invalid key');
});
