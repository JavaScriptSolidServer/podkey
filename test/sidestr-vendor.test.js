/**
 * The vendored sidestr engine (vendor/sidestr/) is exactly what
 * scripts/vendor-sidestr.js wrote from the pinned commits: every file's
 * SHA-256 matches PINS.json, nothing unrecorded is present, and no vendored
 * module imports code from the network (Manifest V3 forbids it).
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { listVendored, patch, PINS } from '../scripts/vendor-sidestr.js';

const base = join(dirname(fileURLToPath(import.meta.url)), '..', 'vendor', 'sidestr');
const record = JSON.parse(readFileSync(join(base, 'PINS.json'), 'utf8'));

describe('vendored sidestr engine', () => {
  it('records the pins the script names', () => {
    assert.deepEqual(record.pins.map((p) => [p.name, p.commit]), PINS.map((p) => [p.name, p.commit]));
  });

  it('every file matches its recorded SHA-256, and nothing else is present', () => {
    const recorded = [];
    for (const pin of record.pins) {
      for (const [file, sum] of Object.entries(pin.files)) {
        const path = `${pin.name}/${file}`; recorded.push(path);
        const actual = createHash('sha256').update(readFileSync(join(base, path), 'utf8')).digest('hex');
        assert.equal(actual, sum, `${path} changed since it was vendored`);
      }
    }
    assert.deepEqual(listVendored(base), recorded.sort());
  });

  it('records the three patches', () => {
    const patched = record.pins.flatMap((p) => Object.keys(p.patched).map((f) => `${p.name}/${f}`)).sort();
    assert.deepEqual(patched, ['explorer/explorer.mjs', 'spec/siding/lib/overlays/evm.mjs', 'spec/siding/lib/parents.mjs']);
  });

  it('no vendored module imports, fetches or evaluates code from the network', () => {
    for (const path of listVendored(base).filter((f) => /\.m?js$/.test(f))) {
      const src = readFileSync(join(base, path), 'utf8');
      assert.doesNotMatch(src, /import\s*\(\s*[`'"]https?:/, `${path} imports from the network`);
      assert.doesNotMatch(src, /from\s*['"]https?:/, `${path} imports from the network`);
      assert.doesNotMatch(src, /new Function|\beval\(/, `${path} evaluates strings`);
    }
  });

  it('the explorer defaults to the vendored engine, and the EVM rule refuses as unsupported', async () => {
    const explorer = await import('../vendor/sidestr/explorer/explorer.mjs');
    assert.match(explorer.CDN, /^file:.*\/vendor\/sidestr\/schema$/);
    assert.match(explorer.SIDESTR, /^file:.*\/vendor\/sidestr\/spec\/siding\/lib$/);
    const { evmOverlay } = await import('../vendor/sidestr/spec/siding/lib/overlays/evm.mjs');
    assert.throws(() => evmOverlay({ id: 'sidestr:x' }), (e) => e.code === 'unsupported');
  });

  it('the vendored records reader refuses a push whose length is not its data (sidestr/spec#17)', async () => {
    const { recordText } = await import('../vendor/sidestr/spec/siding/lib/records.mjs');
    const hx = (t) => Buffer.from(t).toString('hex');
    assert.equal(recordText('6a03' + hx('tally:x')), null, 'bytes after the push');
    assert.equal(recordText('6a07' + hx('abc')), null, 'bytes missing');
    assert.equal(recordText('6a07' + hx('tally:x')), 'tally:x');
  });

  describe('the parent table (patched: Bitcoin testnet5)', () => {
    const BTC = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
    const T4 = '00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043';
    // https://github.com/bitcoin/bips/blob/master/bip-0095.md, "Genesis Block"
    const T5 = '00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497';
    const load = () => import('../vendor/sidestr/spec/siding/lib/parents.mjs');
    const file = 'siding/lib/parents.mjs';
    const vendored = () => readFileSync(join(base, 'spec', file), 'utf8');
    const row = () => vendored().split('\n').filter((l, i, all) => /^ {2}tbtc5:/.test(l) || /^ {2}tbtc5:/.test(all[i - 1] ?? '')).map((l) => `${l}\n`).join('');

    it('resolves tbtc5 and btc:testnet5 to Bitcoin testnet5', async () => {
      const { resolveParent, parentAlias, isBlake2b } = await load();
      const want = { alias: 'tbtc5', network: 'btc:testnet5', label: 'Bitcoin testnet5', family: 'stock', pow: 'sha256d', mainnet: false, genesis: T5 };
      assert.deepEqual(resolveParent('tbtc5'), want);
      assert.deepEqual(resolveParent('btc:testnet5'), want);
      assert.equal(parentAlias('btc:testnet5'), 'tbtc5');
      assert.equal(isBlake2b('tbtc5'), false);
    });

    it('still resolves every other parent exactly as upstream does', async () => {
      const { PARENTS, resolveParent, parentAlias } = await load();
      const upstream = {
        btc: { network: 'btc:mainnet', label: 'Bitcoin mainnet', family: 'stock', pow: 'sha256d', mainnet: true, genesis: BTC },
        tbtc4: { network: 'btc:testnet4', label: 'Bitcoin testnet4', family: 'stock', pow: 'sha256d', mainnet: false, genesis: T4 },
        xbt: { network: 'btc:mainnet-blake2b', label: 'BLAKE2b mainnet (Knots)', family: 'blake2b', pow: 'blake2b', mainnet: true, genesis: BTC, fork: { height: 961640, hash: '0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb' } },
        txbt4: { network: 'btc:testnet4-blake2b', label: 'BLAKE2b testnet4 (Knots)', family: 'blake2b', pow: 'blake2b', mainnet: false, genesis: T4, fork: { height: 150308, hash: '000000000000b9d1b7e1bb0e77215ee92c6ef7ec8f4473e23908380649e779b6' } }
      };
      for (const [alias, entry] of Object.entries(upstream)) {
        assert.deepEqual(resolveParent(alias), { alias, ...entry });
        assert.deepEqual(resolveParent(entry.network), { alias, ...entry });
      }
      assert.deepEqual(Object.keys(PARENTS), ['btc', 'tbtc4', 'xbt', 'txbt4', 'tbtc5', 'ltc', 'vtc']);
      for (const reserved of ['ltc', 'vtc']) assert.throws(() => resolveParent(reserved), /is reserved/);
      for (const unknown of ['tbtc3', 'tbtc6', 'btc:testnet', 'btc:signet', 'TBTC5', '', null]) {
        assert.equal(parentAlias(unknown), null);
        assert.throws(() => resolveParent(unknown), /unknown parent/);
      }
    });

    it('the patch adds the one row to upstream\'s file and nothing else', () => {
      const spec = PINS.find((p) => p.name === 'spec');
      assert.equal(row().split('\n').length, 3, 'the row is two lines');
      const upstream = vendored().replace(row(), '');
      assert.doesNotMatch(upstream, /testnet5|tbtc5/);
      const again = patch(spec, file, upstream);
      assert.equal(again.text, vendored());
      assert.equal(again.note, record.pins.find((p) => p.name === 'spec').patched[file]);
    });

    it('the patch stops when upstream carries testnet5 itself, or its table moved', () => {
      const spec = PINS.find((p) => p.name === 'spec');
      assert.throws(() => patch(spec, file, vendored()), /drop the tbtc5 patch/);
      const upstream = vendored().replace(row(), '');
      assert.throws(() => patch(spec, file, upstream.replace('  ltc:   {', '  ltc: {')), /the parent table moved/);
    });
  });
});
