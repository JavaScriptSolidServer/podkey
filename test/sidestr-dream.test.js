/**
 * A real chain beside Bitcoin testnet5, replayed offline through the spend
 * window's own code (src/sidestr/core.js) and the real vendored engine.
 *
 * The fixtures are `sidestr:dream` as its mirror served it: the sealed chain
 * document, byte for byte, and its block file from the genesis block to block
 * 320. The block index is derived here from the block file, with node:crypto
 * rather than the engine, so the engine is checked against it and not against
 * itself.
 *
 * What is proved: openChain accepts the chain beside `tbtc5` and validates all
 * 321 blocks; the holders' view reads the DREAM issue and finds the whole
 * supply at the key that holds it; a spend of that coin is reviewed under the
 * chain's own rules; and the spend the chain itself confirmed at block 306 is
 * reviewed and finished to the same bytes with the signatures that are on the
 * chain, so the sighash Podkey computes here is the one its validators took.
 *
 * What is stood in: the relays. No tip announcement is fetched or verified
 * (the test holds no signer key and writes none); the announcement openChain
 * is handed names the snapshot's own tip header, and `fetch` serves the
 * fixtures as the mirror. Everything after the announcement is the real path.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import * as secp256k1 from '@noble/secp256k1';
import * as core from '../src/sidestr/core.js';
import { getPublicKey } from '../src/crypto.js';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url));
const chainBytes = fixture('sidestr-dream.chain.json');
const blockFile = fixture('sidestr-dream.blocks.dat');
const chain = JSON.parse(chainBytes.toString('utf8'));
const sha256 = (b) => createHash('sha256').update(b).digest();
const loadJson = async (u) => JSON.parse(await readFile(new URL(u), 'utf8'));

const SIGNER = 'd67d8a3bee60335c4d857a059c6920ebc6bae20b9ab42acb4502cae19ba5ef5f';
const GENESIS = '1efd9f4299f2ac10f40f489c669fec00a35d68903ae58309f53d14cff8bc4328';
const DREAM = '8580a27d0e0cd962f36cd0a86c2393ff4765596c6ba959eccb047960337aa97c';
const SUPPLY = 1_000_000_000;
const ISSUER = '74df2c935a11337e3043da21638fec5e4c41d28e7a1de97a4a9dc4afa0b58b67';
const HOLDER = 'bfcf20d472f0fb143b23cb5be3fa0a040d42176b71f73ca272f6912b1d62a452';
const TIP = 320;
const MIRROR = 'https://mirror.example/dream';

// The block file is a run of records: the height and the block's size, four
// bytes each, then the block. A block's hash is the double SHA-256 of its
// 80-byte header, shown reversed.
const index = [];
for (let offset = 0; offset < blockFile.length;) {
  const size = blockFile.readUInt32LE(offset + 4);
  const hash = Buffer.from(sha256(sha256(blockFile.subarray(offset + 8, offset + 88)))).reverse().toString('hex');
  index.push({ height: index.length, hash, offset, size });
  offset += 8 + size;
}
const headerHex = (h) => blockFile.subarray(index[h].offset + 8, index[h].offset + 88).toString('hex');

let lib;
const realFetch = globalThis.fetch;
let served = TIP; // the height the stand-in mirror has reached

/** Open the chain as the spend window does, from a mirror that has reached `height`. */
function open (height = TIP) {
  served = height;
  const announced = { chainId: chain.id, pubkey: SIGNER, tip: height, mirrors: [MIRROR], headersHex: [headerHex(height)] };
  // the relay query alone is replaced; the mirror is still chosen by the engine, by its document's signer
  const offline = { ...lib, announce: { ...lib.announce, findChain: ({ chainId, fetchJson }) => lib.announce.chooseMirror({ tip: announced, chainId, fetchJson }) } };
  return core.openChain({ lib: offline, chainId: chain.id, relays: [], loadJson });
}

before(async () => {
  lib = await core.loadLib();
  globalThis.fetch = async (url, opts = {}) => {
    if (url === `${MIRROR}/chain.json`) return new Response(chainBytes);
    if (url === `${MIRROR}/blocks.json`) return new Response(JSON.stringify({ network: chain.id, from: 0, to: served, blocks: index.slice(0, served + 1) }));
    const range = /^bytes=(\d+)-(\d+)$/.exec(opts.headers?.range ?? '');
    if (url === `${MIRROR}/blocks.dat` && range) return new Response(blockFile.subarray(Number(range[1]), Number(range[2]) + 1), { status: 206 });
    throw new Error(`the test mirror does not serve ${url}`);
  };
});
after(() => { globalThis.fetch = realFetch; });

describe('the sidestr:dream fixtures', () => {
  it('are the chain document and block file the mirror served', () => {
    assert.equal(sha256(chainBytes).toString('hex'), 'cb0c0e1f696cf2ccc1ee4e17ec99c5588610992c40f166979c7e7f6b31d54794');
    assert.equal(sha256(blockFile).toString('hex'), '4358fcde99e3212e29b9762a75cc7a8b032d1d8526ab7353f52b5c019d2b59f4');
    assert.deepEqual([chain.id, chain.parent, chain.addressPrefix, chain.signer, chain.genesisHash], ['sidestr:dream', 'tbtc5', 'dream', SIGNER, GENESIS]);
    assert.equal(chain.rules, undefined, 'the document names no rules: assets are kept by their holders');
  });

  it('the block file holds blocks 0 to 320 in order, from the document\'s genesis block', () => {
    assert.equal(index.length, TIP + 1);
    index.forEach((e, h) => assert.equal(blockFile.readUInt32LE(e.offset), h));
    assert.equal(index[0].hash, GENESIS);
  });
});

describe('sidestr:dream opens beside Bitcoin testnet5', () => {
  let opened;
  before(async () => { opened = await open(); });

  it('the request for it is well formed', () => {
    assert.deepEqual(core.checkRequest({ chain: 'sidestr:dream', tx: '00' }), { chain: 'sidestr:dream', tx: '00' });
  });

  it('resolves the parent as tbtc5, a test network, and says so in the window', () => {
    assert.equal(opened.parent.alias, 'tbtc5');
    assert.equal(opened.parent.network, 'btc:testnet5');
    assert.equal(opened.parent.mainnet, false);
    assert.equal(core.networkLine(opened.parent), 'Test coins · Bitcoin testnet5');
    assert.equal(opened.ex.parent.alias, 'tbtc5', 'the engine resolved the same parent for its header rules');
  });

  it('validates every block, to the tip the snapshot ends at', () => {
    const { ex } = opened;
    assert.equal(ex.tip().height, TIP);
    assert.equal(ex.blocks.length, TIP + 1);
    assert.equal(ex.blocks[0].hash, GENESIS);
    assert.equal(ex.tip().hash, index[TIP].hash);
    for (const b of ex.blocks) assert.deepEqual([b.height, b.verdict.ok, b.verdict.failed], [b.height, true, []]);
    assert.equal(opened.signer, SIGNER);
    assert.equal(opened.fromCache, null, 'nothing was resumed: every block was checked');
    assert.equal(opened.mirrorNote, `the mirror matches the signer's announcement of ${TIP}`);
  });

  it('keeps Bitcoin\'s 100-block maturity for block rewards', () => {
    assert.equal(opened.ex.k.params.coinbaseMaturity, 100);
  });

  it('refuses a mirror whose document is signed by someone else', async () => {
    const other = { ...lib, announce: { ...lib.announce, findChain: ({ chainId, fetchJson }) => lib.announce.chooseMirror({ tip: { pubkey: 'ab'.repeat(32), tip: TIP, mirrors: [MIRROR], headersHex: [headerHex(TIP)] }, chainId, fetchJson }) } };
    await assert.rejects(core.openChain({ lib: other, chainId: chain.id, relays: [], loadJson }), (e) => e.code === 'unavailable' && /is not the announcer/.test(e.message));
  });

  describe('DREAM', () => {
    let view; let carrier;
    const stranger = `5120${'ab'.repeat(32)}`;
    const me = `5120${HOLDER}`;
    const input = (key) => { const [txid, vout] = key.split(':'); return { prevout: { txid, vout: Number(vout) }, scriptSig: '', sequence: 0xfffffffd }; };
    const encode = (tx) => opened.ex.k.codec.encodeHex('Transaction', { version: 2, lockTime: 0, witness: [], ...tx });
    const tally = (text) => ({ value: 0, scriptPubKey: lib.records.recordScript(text) });

    before(() => {
      view = core.assetView(opened.ex, lib);
      carrier = [...view.carried.keys()][0];
    });

    it('is read from the issue at block 304: no decimals, supply 1,000,000,000', () => {
      assert.equal(view.mode, 'view');
      assert.deepEqual([...view.issued], [[DREAM, { ticker: 'DREAM', decimals: 0, height: 304 }]]);
      assert.equal(opened.ex.blocks[304].txids.includes(DREAM), true);
      const total = [...view.carried.values()].reduce((s, m) => s + (m.get(DREAM) ?? 0), 0);
      assert.equal(total, SUPPLY);
    });

    it('is all on one coin of the key bfcf20d4…a452, moved there at block 306', () => {
      assert.equal(view.carried.size, 1);
      assert.deepEqual([...view.carried.get(carrier)], [[DREAM, SUPPLY]]);
      const coin = opened.ex.utxo.get(carrier);
      assert.equal(coin.output.scriptPubKey, me);
      assert.equal(coin.height, 306);
      assert.equal(coin.output.value, 330);
      assert.match(opened.ex.address(me), /^dream1p/, 'a taproot address under the chain\'s own prefix');
    });

    it('a transfer by its holder is shown as DREAM, to the payee and back, with nothing destroyed', () => {
      const txHex = encode({ inputs: [input(carrier)], outputs: [{ value: 100, scriptPubKey: stranger }, { value: 130, scriptPubKey: me }, tally(`tally:${DREAM}:0=250000000,1=750000000`)] });
      const r = core.review({ ex: opened.ex, lib, view, pub: HOLDER, txHex });
      assert.deepEqual(r.inputs.map((i) => [i.key, i.value, i.carries.map((a) => [a.ticker, a.decimals, a.amount])]), [[carrier, 330, [['DREAM', 0, SUPPLY]]]]);
      assert.deepEqual(r.outputs.map((o) => [o.kind, o.assets.map((a) => [a.ticker, a.amount])]), [['key', [['DREAM', 250_000_000]]], ['change', [['DREAM', 750_000_000]]], ['asset-record', []]]);
      assert.equal(core.formatAsset(r.outputs[0].assets[0].amount, r.outputs[0].assets[0].decimals), '250,000,000');
      assert.match(r.outputs[0].address, /^dream1p/);
      assert.deepEqual(core.sendingOutputs(r.outputs).map((o) => o.vout), [0]);
      assert.equal(r.fee, 100);
      assert.deepEqual(r.destroyed, []);
      assert.deepEqual(r.warnings, [], 'a small fee beside an asset is not flagged');
      assert.equal(r.assetMode, 'view');
      assert.deepEqual(r.sighashes.map((s) => s.ht), [0x01], 'beside stock Bitcoin: BIP 341, SIGHASH_ALL');
    });

    it('a spend that sweeps the coin for its sats is flagged as destroying every DREAM', () => {
      const r = core.review({ ex: opened.ex, lib, view, pub: HOLDER, txHex: encode({ inputs: [input(carrier)], outputs: [{ value: 230, scriptPubKey: stranger }] }) });
      assert.deepEqual(r.destroyed, [{ asset: DREAM, amount: SUPPLY }]);
      assert.deepEqual(r.warnings.map((w) => [w.kind, w.text]), [['destroys', 'This destroys 1,000,000,000 DREAM that your coins carry.']]);
    });

    it('a tally for more DREAM than the coin carries breaks the rule and is flagged', () => {
      const r = core.review({ ex: opened.ex, lib, view, pub: HOLDER, txHex: encode({ inputs: [input(carrier)], outputs: [{ value: 230, scriptPubKey: stranger }, tally(`tally:${DREAM}:0=${SUPPLY + 1}`)] }) });
      assert.deepEqual(r.warnings.map((w) => w.kind), ['destroys', 'breaks']);
      assert.deepEqual(r.outputs[0].assets, []);
    });

    it('anyone else\'s key is refused the coin as not-yours', () => {
      const pub = getPublicKey(Buffer.from(secp256k1.utils.randomSecretKey()).toString('hex')); // a key made for this test
      const txHex = encode({ inputs: [input(carrier)], outputs: [{ value: 230, scriptPubKey: `5120${pub}` }] });
      assert.throws(() => core.review({ ex: opened.ex, lib, view, pub, txHex }), (e) => e.code === 'not-yours' && /is not your coin/.test(e.message));
    });
  });

  describe('the spend the chain confirmed at block 306', () => {
    // the transaction that moved every DREAM from the issuing key to its holder, as the chain holds it
    let onChain; let before306;
    before(async () => {
      onChain = opened.ex.blocks[306].block.transactions[1]; // after the block reward, the block's only transaction
      before306 = await open(305); // the chain as it stood when that spend was asked for
    });

    it('is reviewed for the issuing key as a transfer of 1,000,000,000 DREAM', () => {
      const { ex } = before306;
      assert.equal(ex.tip().height, 305);
      assert.deepEqual(opened.ex.blocks[306].txids.slice(1), [ex.k.codec.txid(onChain)]);
      const view = core.assetView(ex, lib);
      const r = core.review({ ex, lib, view, pub: ISSUER, txHex: ex.k.codec.encodeHex('Transaction', onChain) });
      assert.deepEqual(r.tx.witness, [], 'the signatures on the chain are set aside, as a page\'s would be');
      assert.equal(r.inputs.length, 2);
      assert.deepEqual(r.inputs[0].carries.map((a) => [a.ticker, a.amount]), [['DREAM', SUPPLY]]);
      assert.deepEqual(r.outputs.map((o) => o.kind), ['key', 'asset-record', 'change']);
      assert.equal(r.outputs[0].pubkey, HOLDER);
      assert.deepEqual(r.outputs[0].assets.map((a) => [a.ticker, a.amount]), [['DREAM', SUPPLY]]);
      assert.deepEqual(r.destroyed, []);
      assert.deepEqual(r.warnings, []);
    });

    it('finishes to the bytes on the chain with the chain\'s own signatures', () => {
      const { ex } = before306;
      const r = core.review({ ex, lib, view: core.assetView(ex, lib), pub: ISSUER, txHex: ex.k.codec.encodeHex('Transaction', onChain) });
      // each witness is one 64-byte signature and the hash type Podkey also signs with
      assert.deepEqual(onChain.witness.map((w) => [w.length, w[0].length, w[0].slice(128)]), [[1, 130, '01'], [1, 130, '01']]);
      const signatures = onChain.witness.map((w) => w[0].slice(0, 128));
      const out = core.finish({ ex, lib, reviewed: r, signatures, pub: ISSUER });
      assert.equal(out.tx, ex.k.codec.encodeHex('Transaction', onChain));
      assert.equal(out.txid, opened.ex.blocks[306].txids[1]);
      // and a signature over anything else is still refused
      assert.throws(() => core.finish({ ex, lib, reviewed: r, signatures: [...signatures].reverse(), pub: ISSUER }), /did not verify/);
    });
  });
});
