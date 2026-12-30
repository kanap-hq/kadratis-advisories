import assert from 'node:assert/strict';
import test from 'node:test';
import { checkAgainstReleases, checkContinuity, checkLinks, checkNotes, checkProducts, checkRecords, checkVolume } from '../src/checks.mjs';
import { compress, decompress, parse, serialize } from '../src/feed.mjs';
import { merge } from '../src/merge.mjs';
import { verdict } from '../src/verdict.mjs';

const T1 = '2026-12-26T10:00:00Z';
const T2 = '2026-12-26T16:00:00Z';
const bare = (number, fixed = ['2.1.4']) => ({
  cve: `CVE-2026-${number}`, product: 'server', fixed, status: 'confirmed', method: 'release_notes',
  source_url: 'https://github.com/acme/server/releases/tag/v2.1.4', quote: `- Security: fix CVE-2026-${number}`,
});
const entry = (number, fixed) => ({ ...bare(number, fixed), added_at: T1 });
const feed = (fixes, at = T1) => ({ generated_at: at, fixes });
const pass = (previous, entries, reasons = new Map(), withdrawn = []) => merge({ previous, entries, reasons, products: { server: {} }, withdrawn, now: T2 });

test('the same entry is the same line, whatever the order it came in', () => {
  const a = serialize(feed([entry(20000), entry(9999), entry(10000)])).split('\n');
  const b = serialize(feed([entry(10000), entry(20000), entry(9999)], T2)).split('\n');
  assert.deepEqual(a.slice(1), b.slice(1));
  assert.deepEqual(parse(a.join('\n')).fixes.map(({ cve }) => cve), ['CVE-2026-9999', 'CVE-2026-10000', 'CVE-2026-20000']);
  assert.deepEqual(compress(a.join('\n')), compress(a.join('\n')));
  assert.equal(decompress(compress(a.join('\n'))), a.join('\n'));
});

test('a feed that breaks the format is refused, without quoting its text', () => {
  const good = JSON.parse(serialize(feed([entry(1000)])));
  assert.ok(parse(JSON.stringify(good)));
  assert.throws(() => parse(JSON.stringify({ ...good, format: 2 })), /Unknown feed format/);
  for (const change of [
    { cve: 'cve-2026-1000' }, { product: '../x' }, { fixed: [] }, { fixed: ['2.1.4', '2.0.9'] }, { fixed: ['2.1.4', '2.1.4'] },
    { fixed: ['1..2'] }, { fixed: ['1.2.3.4.5.6.7'] }, { fixed: ['1234567890'] }, { fixed: [''] }, { fixed: ['Patch'] }, { fixed: ['15SU5\n'] }, { fixed: [' 15SU5'] }, { fixed: ['15\u200bSU5'] }, { fixed: ['<b>15</b>'] },
    { fixed: [`${'1'.repeat(40)}a`] }, { fixed: ['15SU5', '15SU5'] }, { fixed: ['2.1.4', '15SU5', '15SU5'] }, { fixed: [15] }, { uncertain_from: '15SU\t5' },
    { status: 'Sure!' }, { status: null }, { uncertain_from: null }, { uncertain_from: '' }, { uncertain_from: 2.2 }, { uncertain_from: '2..2' }, { uncertain_from: '2.1' }, { uncertain_from: '2.0' }, { added_at: 'yesterday' }, { source_url: 'http://github.com/a/b/releases/tag/v1' }, { source_url: 'https://github.com.evil.example/a/b/releases/tag/v1' },
    { source_url: 'https://github.com/a/b/releases/tag/v1"onclick' }, { quote: 'fix CVE-2026-10001' }, { quote: `CVE-2026-1000 ${'x'.repeat(500)}` }, { quote: 'CVE-2026-1000\n::error::SECRET' }, { quote: 'CVE-2026-1000 \u202eSECRET' },
  ]) {
    assert.throws(() => parse(JSON.stringify({ ...good, fixes: [{ ...good.fixes[0], ...change }] })), (error) => /not valid/.test(error.message) && !/SECRET/.test(error.message), JSON.stringify(change));
  }
  assert.equal(parse(JSON.stringify({ ...good, fixes: [{ ...good.fixes[0], uncertain_from: '2.2' }] })).fixes[0].uncertain_from, '2.2');
  assert.throws(() => parse(JSON.stringify({ ...good, fixes: [good.fixes[0], good.fixes[0]] })), /repeats/);
  // A status of a later robot: the entry stays readable, and clears nothing.
  const [later] = parse(JSON.stringify({ ...good, fixes: [{ ...good.fixes[0], status: 'reviewed' }] })).fixes;
  assert.equal(verdict(later, '2.1', '2.1.4'), 'to_confirm');
});

test('a version in its vendor\'s own numbering is kept as written, and has no branch', () => {
  const read = (change) => parse(JSON.stringify({ ...JSON.parse(serialize(feed([entry(1000), entry(1001)]))), fixes: [{ ...entry(1000), ...change }, entry(1001)] })).fixes;
  // Installed versions of digits and dots, in a branch the reader has: they compare with nothing in such an entry.
  const verdicts = (fix) => ['2.1', '14', '15', '16', '9'].flatMap((branch) => ['', '.0', '.1.4', '.99']
    .map((end) => verdict(fix, branch, `${branch}${end}`, { branchReleased: '2024-01-01', generatedAt: T1 })));
  for (const change of [
    ...['15SU5', 'X15.5.20', '3.3 Patch 12', '9.4(5a)', '4.3(6.260049)', 'v2.1.4', '2.1.4-rc1'].map((version) => ({ fixed: [version] })),
    // One is enough, wherever it is, and no order is asked of the list.
    { fixed: ['2.1.4', '15SU5'] }, { fixed: ['15SU5', '2.1.4'] }, { fixed: ['15SU5', '14SU4', '9.1'] }, { uncertain_from: '15SU5' }, { fixed: ['15SU5'], uncertain_from: '2.0' },
  ]) {
    const [fix, other] = read(change);
    assert.deepEqual(fix, { ...entry(1000), ...change });
    assert.deepEqual(new Set(verdicts(fix)), new Set(['to_confirm']), JSON.stringify(change));
    // The entries beside it read as before.
    assert.deepEqual([verdict(other, '2.1', '2.1.3'), verdict(other, '2.1', '2.1.4')], ['affected', 'fixed']);
  }
});

test('added_at stays when an entry grows, leaves or comes back', () => {
  const previous = feed([entry(1000), entry(1001)]);
  const grown = pass(previous, [bare(1000, ['2.0.9', '2.1.4'])], new Map([['server CVE-2026-1001', 'record_disagrees']]));
  assert.deepEqual(grown.fixes.map((fix) => fix.added_at), [T1]);
  assert.deepEqual(grown.withdrawn.map(({ cve, reason, withdrawn_at: at }) => [cve, reason, at]), [['CVE-2026-1001', 'record_disagrees', T2]]);
  assert.ok(grown.withdrawn[0].explanation);
  const back = merge({ previous: feed(grown.fixes, T2), entries: [bare(1001)], reasons: new Map(), products: { server: {} }, withdrawn: grown.withdrawn, now: '2026-12-27T10:00:00Z' });
  assert.equal(back.fixes[0].added_at, T1);
  assert.equal(pass(previous, [bare(1002)]).fixes[0].added_at, T2);
});

test('uncertain_from comes and goes with the notes, and moves nothing else', () => {
  const previous = feed([entry(1000)]);
  const doubtful = pass(previous, [{ ...bare(1000), uncertain_from: '2.2' }]);
  assert.deepEqual([doubtful.fixes[0].added_at, doubtful.fixes[0].uncertain_from, doubtful.withdrawn], [T1, '2.2', []]);
  const held = feed(doubtful.fixes);
  const next = (why, change) => merge({ previous: held, entries: [{ ...bare(1000), ...change }], reasons: new Map(), products: { server: {} }, withdrawn: [], now: T2, whyLifted: () => why });
  const settled = next('settled_by_record', {});
  assert.ok(!('uncertain_from' in settled.fixes[0]));
  assert.deepEqual([settled.fixes[0].added_at, settled.withdrawn[0].uncertain_from, settled.withdrawn[0].reason], [T1, '2.2', 'settled_by_record']);
  checkContinuity(held, feed(settled.fixes, T2), settled.withdrawn);
  assert.throws(() => checkContinuity(held, feed(settled.fixes, T2), []), /doubt from 2\.2 on left without a reason/);
  // It moves to a newer branch: the same rule. To an older one: nothing is lifted.
  const moved = next('settled_by_record', { uncertain_from: '2.3' });
  assert.throws(() => checkContinuity(held, feed(moved.fixes, T2), []), /without a reason/);
  assert.deepEqual(next(null, { uncertain_from: '2.1.9' }).withdrawn, []);
  // Without a reason, the doubt stays.
  assert.equal(next(null, {}).fixes[0].uncertain_from, '2.2');
});

test('nothing leaves without a reason, not even one version of an entry', () => {
  const previous = feed([entry(1000, ['2.0.9', '2.1.4'])]);
  const next = pass(previous, [bare(1000, ['2.1.4'])]);
  assert.deepEqual(next.withdrawn[0].fixed, ['2.0.9']);
  checkContinuity(previous, feed(next.fixes, T2), next.withdrawn);
  assert.throws(() => checkContinuity(previous, feed(next.fixes, T2), []), /without a reason/);
  assert.throws(() => checkContinuity(previous, feed([], T2), next.withdrawn), /without a reason/);
  assert.throws(() => checkContinuity(previous, feed([{ ...entry(1000, ['2.0.9', '2.1.4']), added_at: T2 }], T2), []), /added_at moved/);
  assert.throws(() => checkContinuity(previous, previous, []), /not later/);
});

test('a sudden wave stops the pass, unless a person accepts it', () => {
  const many = (count) => feed(Array.from({ length: count }, (_, i) => entry(10000 + i)));
  assert.throws(() => checkVolume(many(300), many(600), false), /300 fixed versions added/);
  assert.throws(() => checkVolume(many(300), many(200), false), /100 fixed versions removed/);
  checkVolume(many(300), many(340), false);
  checkVolume(many(300), many(600), true);
  // The first feed is accepted by a person too: a lost feed never passes for a first run.
  assert.throws(() => checkVolume(null, many(6), false), /No feed in place/);
  checkVolume(null, many(6), true);
});

test('a product that loses most of its entries, or a record that vanishes, stops the pass', () => {
  const small = (count) => Array.from({ length: count }, (_, i) => ({ ...entry(20000 + i), product: 'small' }));
  const large = Array.from({ length: 200 }, (_, i) => entry(10000 + i));
  assert.throws(() => checkVolume(feed([...large, ...small(6)]), feed([...large, ...small(2)]), false), /Most entries left: small/);
  checkVolume(feed([...large, ...small(6)]), feed([...large, ...small(4)]), false);
  assert.throws(() => checkRecords(feed([entry(1000)]), new Map([['CVE-2026-1000', null]])), /no longer finds it/);
  checkRecords(feed([entry(1000)]), new Map([['CVE-2026-1000', {}], ['CVE-2026-1001', null]]));
  checkRecords(null, new Map([['CVE-2026-1000', null]]));
  const product = { stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$' };
  const sources = (tag, notes) => new Map([['server', { product, releases: [{ tag, notes }] }]]);
  assert.throws(() => checkNotes(feed([entry(1000)]), sources('v2.1.4', ' \n'), false), /notes of 2\.1\.4 gave an entry, and are now empty/);
  checkNotes(feed([entry(1000)]), sources('v2.1.4', ''), true);
  checkNotes(feed([entry(1000)]), sources('v2.1.5', ''), false);
});

test('an entry is signed only for a product read here, from its own repository, at a fixed version', () => {
  const products = { server: { repository: 'acme/server', stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$' } };
  checkProducts([entry(1000)], products);
  const source = (path) => [{ ...entry(1000), source_url: `https://github.com/${path}` }];
  assert.throws(() => checkProducts([{ ...entry(1000), product: 'other' }], products), /does not list/);
  assert.throws(() => checkProducts([{ ...entry(1000), product: 'constructor' }], products), /does not list/);
  assert.throws(() => checkProducts(source('evil/server/releases/tag/v2.1.4'), products), /not in acme\/server/);
  assert.throws(() => checkProducts(source('acme/server/releases/tag/v2.1.5'), products), /not the page of a fixed version/);
  assert.throws(() => checkProducts(source('acme/server/releases/tag/client%2Fv2.1.4'), products), /not the page of a fixed version/);
  assert.throws(() => checkProducts([{ ...entry(1000), status: 'to_confirm' }], products), /does not write/);
  // Readers accept these and compare them with nothing: a prefix left in place would lose the verdict in silence.
  for (const change of [{ fixed: ['v2.1.4'] }, { fixed: ['2.1.4', '15SU5'] }, { uncertain_from: 'v2.2' }]) assert.throws(() => checkProducts([{ ...entry(1000), ...change }], products), /digits and dots only/);
});

test('a version the vendor never released, or a quote it never wrote, stops the pass', () => {
  const product = { stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$', branches: ['2.1'] };
  const release = { publishedAt: T1, tag: 'v2.1.4', prerelease: false, url: bare(1000).source_url, notes: 'x\n- Security: fix CVE-2026-1000\ny' };
  const sources = (releases, tags = ['v2.1.4']) => new Map([['server', { product, releases, tags }]]);
  checkAgainstReleases([entry(1000)], sources([release]));
  assert.throws(() => checkAgainstReleases([entry(1000, ['2.1.5'])], sources([release])), /not a release/);
  assert.throws(() => checkAgainstReleases([entry(1000)], sources([release], [])), /not a release/);
  assert.throws(() => checkAgainstReleases([entry(1000)], sources([{ ...release, notes: 'fix CVE-2026-10001' }])), /do not name/);
  const doubtful = [{ ...entry(1000), uncertain_from: '2.2' }];
  checkAgainstReleases(doubtful, sources([release, { ...release, tag: 'v2.2.0', url: 'x' }], ['v2.1.4', 'v2.2.0']));
  assert.throws(() => checkAgainstReleases(doubtful, sources([release])), /2\.2 is not a branch/);
  assert.throws(() => checkAgainstReleases([{ ...entry(1000), quote: 'Fixed CVE-2026-1000' }], sources([release])), /quote is not in the notes/);
  assert.throws(() => checkAgainstReleases([{ ...entry(1000), source_url: `${release.url}0` }], sources([release])), /source is not/);
});

test('a new address must answer', async () => {
  const asked = [];
  const request = (status) => async (url) => { asked.push(url); return status; };
  await checkLinks(null, feed([entry(1000)]), request(200));
  await checkLinks(feed([entry(1000)]), feed([entry(1000)]), request(404));
  assert.equal(asked.length, 1);
  await assert.rejects(checkLinks(null, feed([entry(1000)]), request(404)), /answers 404/);
});
