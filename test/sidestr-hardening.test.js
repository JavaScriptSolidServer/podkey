/**
 * Tests for the sidechain spend hardening (issue #37): sats in a record output
 * burn with a warning, first-spend pinning needs a backed tip, mirror URLs are
 * public https only, the engine runs on @noble backends, hidden characters
 * never reach the window, and the input count is read without the engine.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import * as secp256k1 from '@noble/secp256k1';
import * as core from '../src/sidestr/core.js';
import { checkMirrorUrl } from '../src/sidestr/mirror.js';
import { inputCount } from '../src/sidestr/request.js';
import { nobleSha256, nobleSchnorrVerify, nobleEcdsaVerify } from '../src/sidestr/backends.js';
import { getPublicKey } from '../src/crypto.js';

const loadJson = async (u) => JSON.parse(await readFile(new URL(u), 'utf8'));
const chain = JSON.parse(await readFile(new URL('./fixtures/sidestr-dreamlab.chain.json', import.meta.url), 'utf8'));
const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const secret = hex(secp256k1.utils.randomSecretKey());
const pub = getPublicKey(secret);
const me = `5120${pub}`;
const stranger = `5120${'ab'.repeat(32)}`;
const T = (n) => String(n).repeat(64).slice(0, 64);

let lib, engine;
before(async () => {
  lib = await core.loadLib();
  engine = await lib.explorer.loadEngine(chain, { loadJson });
});
// leave the shared module state on the real backends whatever a test installed
after(async () => { await core.loadLib(); });

const makeEx = (utxo) => ({ k: engine.k, hash: engine.hash, chain, rules: { overlays: [], assets: null }, utxo: new Map(utxo), blocks: [], tip: () => ({ height: 200 }) });
const coin = (value) => ({ output: { value, scriptPubKey: me }, height: 10, coinbase: false, outpoint: {} });
const input = (txid, vout = 0) => ({ prevout: { txid, vout }, scriptSig: '', sequence: 0xfffffffd });
const encode = (tx) => engine.k.codec.encodeHex('Transaction', { version: 2, lockTime: 0, witness: [], ...tx });
const review = (outputs, value = 1_000_000) => core.review({
  ex: makeEx([[`${T(1)}:0`, coin(value)]]), lib, pub, view: core.assetView(makeEx([]), lib),
  txHex: encode({ inputs: [input(T(1))], outputs })
});

describe('sats in a record output burn', () => {
  const tally = () => lib.records.recordScript(`tally:${T(7)}:0=1`);

  it('a tally that carries sats is a burn warning, listed under Sending with its amount', () => {
    const r = review([{ value: 1_000, scriptPubKey: stranger }, { value: 998_000, scriptPubKey: tally() }]);
    assert.equal(r.outputs[1].kind, 'asset-record');
    const burn = r.warnings.find((w) => w.kind === 'burn');
    assert.ok(burn && /998,000 sats/.test(burn.text));
    const sending = core.sendingOutputs(r.outputs);
    assert.deepEqual(sending.map((o) => [o.vout, o.value]), [[0, 1_000], [1, 998_000]]);
    assert.match(core.recordLine(r.outputs[1]), /998,000 sats$/);
  });

  it('a tally with no sats stays quiet and out of Sending', () => {
    const r = review([{ value: 1_000, scriptPubKey: stranger }, { value: 0, scriptPubKey: tally() }, { value: 990_000, scriptPubKey: me }]);
    assert.equal(r.warnings.filter((w) => w.kind === 'burn').length, 0);
    assert.deepEqual(core.sendingOutputs(r.outputs).map((o) => o.vout), [0]);
  });
});

describe('first spend needs a backed tip', () => {
  const SIGNER = 'cd'.repeat(32);
  const harness = ({ height, headerAt, mirror = 'https://mirror.example/chain' }) => {
    const fakeLib = {
      announce: {
        findChain: async ({ fetchJson }) => {
          // a candidate on this machine is refused before any request is made
          await assert.rejects(fetchJson('https://127.0.0.1/chain.json'), /private or local/);
          await assert.rejects(fetchJson('http://mirror.example/chain.json'), /https/);
          return { mirror, chain: {}, tip: { pubkey: SIGNER, tip: 5, headersHex: ['aa', 'BB'] } }; },
        fetchLatestTip: async () => null,
        judgeMirror: () => ({ ok: true, note: 'matches' })
      },
      parents: { resolveParent: () => ({ mainnet: false, label: 'test' }) },
      nostr: { verifyNostrEvent: () => true },
      explorer: {
        Explorer: class {
          constructor () { this.chain = { id: 'sidestr:x', signer: SIGNER }; this.blocks = []; }
          async open () {}
          tip () { return { height }; }
          headerHex (h) { return h === height ? headerAt : null; }
        }
      }
    };
    return (pinned) => core.openChain({ lib: fakeLib, chainId: 'sidestr:x', pinned });
  };

  it('refuses when the mirror has not reached the claimed tip, or holds another header there', async () => {
    await assert.rejects(harness({ height: 4, headerAt: 'aa' })(null), /no matching block/);
    await assert.rejects(harness({ height: 5, headerAt: 'cc' })(null), /no matching block/);
  });

  it('accepts a mirror whose header at the claimed tip matches (case aside)', async () => {
    const o = await harness({ height: 5, headerAt: 'bb' })(null);
    assert.equal(o.signer, SIGNER);
  });

  it('a pinned chain tolerates a mirror that lags', async () => {
    const o = await harness({ height: 4, headerAt: 'aa' })(SIGNER);
    assert.equal(o.signer, SIGNER);
  });

  it('refuses a private mirror before an explorer is built', async () => {
    await assert.rejects(harness({ height: 5, headerAt: 'bb', mirror: 'https://192.168.1.5/chain' })(null), /private or local/);
  });
});

describe('mirror URLs', () => {
  it('accepts public https hosts', () => {
    for (const u of ['https://mirror.example/chain/', 'https://8.8.8.8/x', 'https://[2606:4700::1111]/x', 'https://sub.host.example:8443/a']) assert.doesNotThrow(() => checkMirrorUrl(u), u);
    assert.equal(checkMirrorUrl('https://mirror.example/chain/'), 'https://mirror.example/chain');
  });

  it('refuses other schemes, credentials and local names', () => {
    for (const u of ['http://mirror.example/', 'file:///etc/passwd', 'ftp://x.example/', 'https://user:pw@mirror.example/', 'not a url', 'https://localhost/', 'https://localhost./', 'https://app.localhost/', 'https://printer.local/', 'https://printer.local./']) {
      assert.throws(() => checkMirrorUrl(u), (e) => e.code === 'unavailable', u);
    }
  });

  it('refuses loopback, private, link-local and shared IPv4, in any spelling', () => {
    for (const h of ['127.0.0.1', '127.8.8.8', '0.0.0.0', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '224.0.0.1', '0x7f.1', '2130706433', '017700000001', '127.1']) {
      assert.throws(() => checkMirrorUrl(`https://${h}/`), (e) => e.code === 'unavailable', h);
    }
    assert.doesNotThrow(() => checkMirrorUrl('https://172.32.0.1/'));
  });

  it('refuses private IPv6, including mapped and embedded IPv4', () => {
    for (const h of ['::', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:c0a8:1', '64:ff9b::7f00:1', '2002:7f00:1::1', '2001:db8::1']) {
      assert.throws(() => checkMirrorUrl(`https://[${h}]/`), (e) => e.code === 'unavailable', h);
    }
  });
});

describe('the engine runs on @noble', () => {
  // https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
  const V0 = { pub: 'F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9', msg: '00'.repeat(32), sig: 'E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0' };
  const V1 = { pub: 'DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659', msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89', sig: '6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A' };
  const V5 = { pub: 'EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34', msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89', sig: '6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B' };
  const V6 = { pub: 'DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659', msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89', sig: 'FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2' };
  const check = (fn, v) => fn(bytes(v.msg), bytes(v.sig), bytes(v.pub));

  it('BIP 340: valid vectors verify, an off-curve key and an odd-y R do not', () => {
    for (const v of [V0, V1]) assert.equal(check(nobleSchnorrVerify, v), true);
    for (const v of [V5, V6]) assert.equal(check(nobleSchnorrVerify, v), false);
    assert.equal(nobleSchnorrVerify(bytes(V0.msg), bytes(V0.sig).slice(1), bytes(V0.pub)), false);
  });

  it('SHA-256 agrees with node:crypto', () => {
    for (const data of ['', 'abc', 'x'.repeat(1000)]) assert.equal(hex(nobleSha256(Buffer.from(data))), createHash('sha256').update(data).digest('hex'));
  });

  it('ECDSA verifies, including a high-S signature, and rejects another message', () => {
    const msg = bytes(createHash('sha256').update('m').digest('hex'));
    const sk = bytes(secret);
    const sig = secp256k1.sign(msg, sk, { prehash: false, lowS: false });
    const r = BigInt(`0x${hex(sig.slice(0, 32))}`); const s = BigInt(`0x${hex(sig.slice(32))}`);
    const point = secp256k1.Point.fromBytes(secp256k1.getPublicKey(sk, false));
    const key = [point.x, point.y];
    const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    assert.equal(nobleEcdsaVerify(msg, { r, s }, key), true);
    assert.equal(nobleEcdsaVerify(msg, { r, s: N - s }, key), true, 'high-S is valid to the engine, so to the backend');
    assert.equal(nobleEcdsaVerify(bytes('11'.repeat(32)), { r, s }, key), false);
  });

  it('loadLib installs the backends in the instances review and finish use', async () => {
    const calls = { sha: 0, schnorr: 0, ecdsa: 0 };
    const spies = {
      sha256: (d) => { calls.sha++; return nobleSha256(d); },
      schnorrVerify: (...a) => { calls.schnorr++; return nobleSchnorrVerify(...a); },
      ecdsaVerify: (...a) => { calls.ecdsa++; return nobleEcdsaVerify(...a); }
    };
    const spied = await core.loadLib(undefined, spies);
    // the explorer's engine and the lib are one module instance each
    engine.hash.sha256(Buffer.from('abc'));
    assert.ok(calls.sha >= 1, 'the engine hash goes through the backend');
    assert.equal(spied.secp.verifySchnorr(bytes(V0.msg), bytes(V0.sig), bytes(V0.pub)), true);
    assert.equal(calls.schnorr, 1);
    const sk = bytes(secret);
    const sig = secp256k1.sign(bytes('22'.repeat(32)), sk, { prehash: false, lowS: false });
    const point = secp256k1.Point.fromBytes(secp256k1.getPublicKey(sk, false));
    spied.secp.verifyEcdsa(bytes('22'.repeat(32)), { r: BigInt(`0x${hex(sig.slice(0, 32))}`), s: BigInt(`0x${hex(sig.slice(32))}`) }, [point.x, point.y]);
    assert.equal(calls.ecdsa, 1);

    // and a real review + signature check runs through them end to end
    calls.sha = 0; calls.schnorr = 0;
    const ex = makeEx([[`${T(1)}:0`, coin(10_000)]]);
    const r = core.review({ ex, lib: spied, view: core.assetView(makeEx([]), spied), pub, txHex: encode({ inputs: [input(T(1))], outputs: [{ value: 9_000, scriptPubKey: stranger }] }) });
    const { signSighashes } = await import('../src/crypto.js');
    core.finish({ ex, lib: spied, reviewed: r, signatures: signSighashes(r.sighashes.map((s) => s.digest), secret), pub });
    assert.ok(calls.sha > 0 && calls.schnorr > 0, `sighash and verification used the backends (${JSON.stringify(calls)})`);
    await core.loadLib(); // back to the real backends
  });
});

describe('displayed text', () => {
  it('cleanText strips controls, bidi and invisible characters and caps the length', () => {
    assert.equal(core.cleanText('pay‮evil⁦x⁩​\u0085\u0000 me '), 'payevilx me');
    assert.equal(core.cleanText('﻿  a؜b \u007f'), 'ab');
    assert.equal(core.cleanText('x'.repeat(300), 10), `${'x'.repeat(10)}…`);
    assert.equal(core.cleanText(undefined), '');
  });

  it('a self-chosen name is a labelled second line, never a bare headline', () => {
    const line = core.selfChosenName('Alice‮');
    assert.match(line, /self-chosen/);
    assert.ok(line.includes('Alice') && !line.includes('‮'));
    assert.equal(core.selfChosenName('​‮'), null);
  });
});

describe('inputCount reads the input count without the engine', () => {
  const tx = (n, witness) => encode({
    inputs: Array.from({ length: n }, (_, i) => input(T((i % 9) + 1), i)),
    outputs: [{ value: 1, scriptPubKey: stranger }],
    witness: witness ? Array.from({ length: n }, () => ['ff'.repeat(65)]) : []
  });
  it('agrees with the codec for 1, 3 and 253 inputs, with and without a witness', () => {
    for (const n of [1, 3, 252, 253, 300]) {
      for (const w of [false, true]) {
        const h = tx(n, w);
        assert.equal(inputCount(h), n, `${n} inputs, witness ${w}`);
        assert.equal(engine.k.codec.decode('Transaction', h).inputs.length, n);
      }
    }
  });
  it('refuses what has no readable count', () => {
    for (const h of ['', '02000000', '0200000000', '02000000ff', '0200000000010000']) assert.throws(() => inputCount(h), (e) => e.code === 'invalid', h);
  });
});
