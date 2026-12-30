import assert from 'node:assert/strict';
import test from 'node:test';
import { checkContinuity, checkProducts } from '../src/checks.mjs';
import { hold, withoutPrecautions } from '../src/failing.mjs';
import { parse, serialize } from '../src/feed.mjs';
import { merge } from '../src/merge.mjs';
import { readSources } from '../src/pass.mjs';
import { verdict } from '../src/verdict.mjs';

const [T0, T1, T2, T3] = ['2026-12-01T10:00:00Z', '2026-12-26T10:00:00Z', '2026-12-26T16:00:00Z', '2026-12-26T22:00:00Z'];
const server = { name: 'Server', repository: 'acme/server', stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$', branches: ['2.2', '2.1', '1.9'], cve_names: [['Acme', 'Server']], cpe_products: [] };
const products = { server, client: { ...server, name: 'Client', repository: 'acme/client' }, suite: { name: 'Suite', errata: {}, branches: ['4.21'], cve_names: [['Acme', 'Suite']], cpe_products: [] } };
const release = { tag: 'v2.1.4', prerelease: false, publishedAt: T0, url: 'https://github.com/acme/server/releases/tag/v2.1.4', notes: '- Security: fix CVE-2026-1000' };
const good = { releases: [release], tags: ['v2.1.4'] };
const entry = (product, { cve = 'CVE-2026-1000', fixed = ['2.1.4'], ...change } = {}) => ({
  cve, product, fixed, status: 'confirmed', method: 'release_notes', added_at: T0,
  source_url: `https://github.com/acme/${product}/releases/tag/v${fixed[0]}`, quote: `- Security: fix ${cve}`, ...change,
});

test('a source that fails does not stop the others, and says why without quoting the page', async () => {
  const answers = { Server: () => good, Client: () => JSON.parse('<html>secret words</html>'), Suite: () => { throw new Error('Red Hat answered 403'); } };
  const { sources, failed } = await readSources(products, 'token', async (product) => answers[product.name]());
  assert.deepEqual([...sources.keys()], ['server']);
  assert.deepEqual(Object.fromEntries(failed), { client: 'an answer that cannot be read', suite: 'Red Hat answered 403' });
  const empty = await readSources(products, 'token', async (product) => (product.name === 'Server' ? good : { releases: [], tags: [] }));
  assert.equal(empty.failed.get('client'), 'no release or no tag read');
  await assert.rejects(readSources(products, 'token', async () => { throw new TypeError('fetch failed'); }), /No source could be read: server, no answer/);
});

test('its entries stay, and no branch that nobody looked at is cleared meanwhile', () => {
  const previous = parse(serialize({ generated_at: T1, fixes: [
    entry('server'), entry('server', { cve: 'CVE-2026-1001', uncertain_from: '2.2' }), entry('server', { cve: 'CVE-2026-1002', uncertain_from: '2.7' }), entry('server', { cve: 'CVE-2026-1003', fixed: ['2.4.0'] }), entry('client'), entry('suite', { uncertain_from: '2.2', method: 'security_advisory', source_url: 'https://access.redhat.com/errata/RHSA-2026:1000' }),
  ] }));
  const failed = new Map([['server', 'GitHub answered 502'], ['suite', 'Red Hat answered 403']]);
  const { entries, failing } = hold({ previous, failed, before: [{ product: 'suite', since: T0, why: 'x', doubts: {} }], products, now: T2 });
  assert.deepEqual(entries.map(({ product, uncertain_from: from }) => `${product} ${from}`), ['server 2.3', 'server 2.2', 'server 2.3', 'server 2.5', 'suite 2.2']);
  assert.deepEqual(failing.map(({ product, since, why }) => [product, since, why]), [['server', T2, 'GitHub answered 502'], ['suite', T0, 'Red Hat answered 403']]);

  // 2.3 opened while the source failed: it may lack the fix. 2.2 was looked at before.
  const read = (fix, branch) => verdict(fix, branch, `${branch}.0`, { branchReleased: '2026-12-02', generatedAt: T2 });
  assert.deepEqual([read(entry('server'), '2.3'), read(entries[0], '2.3'), read(entries[0], '2.2')], ['not_concerned', 'to_confirm', 'not_concerned']);

  // The pass publishes them with the entries it could read, and nothing leaves.
  const client = { ...entry('client') };
  const { fixes, withdrawn } = merge({ previous, entries: [client, ...entries], reasons: new Map(), products, withdrawn: [], now: T2 });
  const next = parse(serialize({ generated_at: T2, fixes }));
  assert.equal(next.fixes.length, previous.fixes.length);
  assert.deepEqual(withdrawn, []);
  checkContinuity(previous, next, withdrawn);
  checkProducts(next.fixes.filter(({ product }) => product !== 'suite'), products);

  // The source still fails: the same bytes. It answers again: the precaution leaves, and is no news.
  const restored = withoutPrecautions(next, failing);
  assert.deepEqual(restored.fixes, previous.fixes);
  const again = hold({ previous: restored, failed, before: failing, products, now: T3 });
  assert.deepEqual([again.entries, again.failing], [entries, failing]);
  const back = merge({ previous: restored, entries: previous.fixes, reasons: new Map(), products, withdrawn: [], now: T3 });
  assert.deepEqual(back.withdrawn, []);
  assert.doesNotThrow(() => checkContinuity(restored, parse(serialize({ generated_at: T3, fixes: back.fixes })), []));
  assert.throws(() => checkContinuity(next, parse(serialize({ generated_at: T3, fixes: back.fixes })), []), /the doubt from 2\.3 on left without a reason/);
});

test('a source that never answered yet has nothing to keep', () => {
  const { entries, failing } = hold({ previous: null, failed: new Map([['suite', 'Red Hat answered 403']]), before: [], products, now: T1 });
  assert.deepEqual([entries, failing], [[], [{ product: 'suite', since: T1, why: 'Red Hat answered 403', doubts: {} }]]);
  assert.equal(withoutPrecautions(null, failing), null);
});
