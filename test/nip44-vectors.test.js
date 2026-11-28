/**
 * Runs the published NIP-44 v2 vector file (test/fixtures/nip44.vectors.json,
 * vendored unchanged from github.com/paulmillr/nip44) against src/nip44.js:
 * every valid and every invalid group.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha256';
import {
  bytesToHex,
  calcPaddedLen,
  decrypt,
  encrypt,
  getConversationKey,
  getMessageKeys,
  hexToBytes
} from '../src/nip44.js';
import { getPublicKey } from '../src/crypto.js';

const { valid, invalid } = JSON.parse(
  readFileSync(new URL('./fixtures/nip44.vectors.json', import.meta.url), 'utf8')
).v2;

const repeatPattern = ({ pattern, repeat }) => pattern.repeat(repeat);

describe('NIP-44 v2 published vectors: valid', () => {
  it('get_conversation_key', () => {
    for (const v of valid.get_conversation_key) {
      assert.equal(bytesToHex(getConversationKey(v.sec1, v.pub2)), v.conversation_key);
    }
  });

  it('get_message_keys', () => {
    const conversationKey = hexToBytes(valid.get_message_keys.conversation_key);
    for (const v of valid.get_message_keys.keys) {
      const keys = getMessageKeys(conversationKey, hexToBytes(v.nonce));
      assert.equal(bytesToHex(keys.chachaKey), v.chacha_key);
      assert.equal(bytesToHex(keys.chachaNonce), v.chacha_nonce);
      assert.equal(bytesToHex(keys.hmacKey), v.hmac_key);
    }
  });

  it('calc_padded_len', () => {
    for (const [len, padded] of valid.calc_padded_len) {
      assert.equal(calcPaddedLen(len), padded);
    }
  });

  it('encrypt_decrypt', () => {
    for (const v of valid.encrypt_decrypt) {
      const conversationKey = hexToBytes(v.conversation_key);
      assert.equal(bytesToHex(getConversationKey(v.sec1, getPublicKey(v.sec2))), v.conversation_key);
      assert.equal(encrypt(v.plaintext, conversationKey, hexToBytes(v.nonce)), v.payload);
      assert.equal(decrypt(v.payload, conversationKey), v.plaintext);
    }
  });

  it('encrypt_decrypt_long_msg', () => {
    for (const v of valid.encrypt_decrypt_long_msg) {
      const conversationKey = hexToBytes(v.conversation_key);
      const plaintext = repeatPattern(v);
      assert.equal(bytesToHex(sha256(new TextEncoder().encode(plaintext))), v.plaintext_sha256);
      const payload = encrypt(plaintext, conversationKey, hexToBytes(v.nonce));
      assert.equal(bytesToHex(sha256(new TextEncoder().encode(payload))), v.payload_sha256);
      assert.equal(decrypt(payload, conversationKey), plaintext);
    }
  });
});

describe('NIP-44 v2 published vectors: invalid', () => {
  it('encrypt_msg_lengths are refused', () => {
    const conversationKey = new Uint8Array(32).fill(1);
    for (const len of invalid.encrypt_msg_lengths) {
      assert.throws(() => encrypt('a'.repeat(len), conversationKey), /Invalid plaintext length/, `length ${len}`);
    }
    assert.throws(() => encrypt('', conversationKey), /Invalid plaintext length/);
  });

  it('get_conversation_key rejects every bad key pair', () => {
    for (const v of invalid.get_conversation_key) {
      assert.throws(() => getConversationKey(v.sec1, v.pub2), undefined, v.note);
    }
  });

  it('decrypt rejects every bad payload', () => {
    for (const v of invalid.decrypt) {
      assert.throws(() => decrypt(v.payload, hexToBytes(v.conversation_key)), undefined, v.note);
    }
  });
});

describe('NIP-44 decrypt length bounds', () => {
  const key = new Uint8Array(32).fill(7);

  it('refuses a payload string over the maximum before decoding', () => {
    assert.throws(() => decrypt('A'.repeat(87473), key), /Invalid payload length/);
  });

  it('refuses a payload string under the minimum', () => {
    assert.throws(() => decrypt('A'.repeat(131), key), /Invalid payload length/);
  });

  it('round-trips the largest plaintext, whose payload sits exactly on the limit', () => {
    const plaintext = 'a'.repeat(65535);
    const payload = encrypt(plaintext, key);
    assert.equal(payload.length, 87472);
    assert.equal(decrypt(payload, key), plaintext);
  });

  it('refuses a decoded size over the maximum even when the string is within bounds', () => {
    // 65604 bytes encode to 87472 characters: in range as text, one byte too many decoded.
    const bytes = new Uint8Array(65604);
    bytes[0] = 2;
    assert.throws(() => decrypt(Buffer.from(bytes).toString('base64'), key), /Invalid payload length/);
  });
});
