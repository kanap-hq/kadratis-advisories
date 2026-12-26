import assert from 'node:assert/strict';
import test from 'node:test';
import { leavesOpen, statusInBlock } from '../src/cve.mjs';
import { entryFor, historyOf, mentionsOf, whyLifted } from '../src/entries.mjs';

const product = {
  repository: 'acme/server', stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$', branches: ['2.1', '2.0', '1.9'],
  cve_names: [['Acme', 'Server']], other_numbering: [['Rebuilder', 'Build of Server']], cpe_products: ['a:acme:server'],
};
const CVE = 'CVE-2026-1000';
const release = (tag, day, notes = '', prerelease = false) => ({ tag, prerelease, notes, publishedAt: `2026-${day}T10:00:00Z`, url: `https://github.com/acme/server/releases/tag/${tag}` });
const fix = `- Security: fix ${CVE}`;
/** A record written on 1 December 2026, unless `at` says otherwise. */
const record = (versions = [], block = {}, at = '2026-12-01') => ({ cveMetadata: { cveId: CVE, state: 'PUBLISHED' }, containers: { cna: { providerMetadata: { dateUpdated: `${at}T00:00:00Z` }, affected: [{ vendor: 'Acme', product: 'Server', versions, ...block }] } } });

function run(releases, { cveRecord = record(), extraTags = [], tags, dates = {}, ...rest } = {}) {
  const tested = rest.product ?? product;
  const history = historyOf(tested, releases, tags ?? [...releases.map(({ tag }) => tag), ...extraTags], new Map(Object.entries(dates)));
  const mentions = mentionsOf(history).get(CVE);
  return mentions ? entryFor({ cve: CVE, productKey: 'server', product: tested, mentions, history, record: cveRecord }) : { reason: 'not_named' };
}

const base = [release('v2.1.0', '01-10'), release('v2.0.0', '01-01'), release('v1.9.0', '01-01')];

test('one fixed version per branch, in order, with the first announcement as its source', () => {
  const { entry } = run([...base, release('v2.1.4', '06-01', fix), release('v2.0.9', '06-02', fix)]);
  assert.deepEqual(entry.fixed, ['2.0.9', '2.1.4']);
  assert.equal(entry.source_url, 'https://github.com/acme/server/releases/tag/v2.1.4');
  assert.equal(entry.quote, fix);
});

test('pre-releases, other components and releases without a tag are not fixed versions', () => {
  assert.equal(run([...base, release('v2.1.4-rc1', '06-01', fix, true)]).reason, 'not_named');
  assert.equal(run([...base, release('v2.1.4', '06-01', fix, true)]).reason, 'not_named');
  assert.equal(run([...base, release('client/v2.1.4', '06-01', fix)]).reason, 'not_named');
  const releases = [...base, release('v2.1.4', '06-01', fix)];
  assert.equal(run(releases, { tags: base.map(({ tag }) => tag) }).reason, 'not_named');
});

test('a fix announced twice in a branch is a doubt', () => {
  assert.equal(run([...base, release('v2.1.4', '06-01', fix), release('v2.1.5', '07-01', fix)]).reason, 'named_twice_in_a_branch');
});

test('the CVE of a dependency is not a vulnerability of the product', () => {
  const other = record([], { vendor: 'Go standard library', product: 'net/http' });
  assert.equal(run([...base, release('v2.1.4', '06-01', fix)], { cveRecord: other }).reason, 'record_names_another_product');
  assert.equal(run([...base, release('v2.1.4', '06-01', fix)], { cveRecord: null }).reason, 'record_not_published');
});

test('a rebuild of the product names it, and its own version numbers are ignored', () => {
  const rebuilt = record([{ version: '2.1.9-2', lessThan: '*', status: 'unaffected' }], { vendor: 'Rebuilder', product: 'Build of Server', defaultStatus: 'affected' });
  assert.ok(run([...base, release('v2.1.4', '06-01', fix)], { cveRecord: rebuilt }).entry);
});

test('a record that contradicts the notes wins: Node.js 22.23.5 announced a fix that came in 22.24.0', () => {
  const releases = [...base, release('v2.1.4', '06-01', fix), release('v2.1.5', '07-01')];
  assert.equal(run(releases, { cveRecord: record([{ version: '2.1.0', lessThan: '2.1.5', status: 'affected' }]) }).reason, 'record_disagrees');
  assert.equal(run(releases, { cveRecord: record([{ version: '2.1.0', lessThan: '2.1.3', status: 'affected' }]), extraTags: ['v2.1.3'] }).reason, 'record_disagrees');
  assert.equal(run(releases, { cveRecord: record([{ version: '2.1.0', lessThan: 'build 77', status: 'affected' }]) }).reason, 'record_unreadable');
  assert.ok(run(releases, { cveRecord: record([{ version: '2.1.0', lessThan: '2.1.4', status: 'affected' }]) }).entry);
});

test('a newer branch that may lack the fix is uncertain, until the notes settle it', () => {
  const from = (...args) => { const { entry, reason } = run(...args); assert.equal(reason, undefined); return entry.uncertain_from; };
  const old = release('v2.0.9', '06-01', fix);
  // 2.1 was open before the fix and says nothing. The doubt starts at the oldest such branch.
  assert.equal(from([...base, old]), '2.1');
  assert.equal(from([...base, old, release('v2.2.0', '06-11')]), '2.1');
  // 2.2 opens ten days after the fix: it may have been cut before.
  const both = [...base, old, release('v2.1.4', '06-01', fix)];
  assert.equal(from([...both, release('v2.2.0', '06-11')]), '2.2');
  assert.equal(from([...both, release('v2.2.0', '09-11')]), undefined);
  // Its first candidate came out before the fix, and the final release is there, or still to come.
  assert.equal(from([...both, release('v2.2.0-rc1', '05-20', '', true), release('v2.2.0', '09-11')]), '2.2');
  assert.equal(from([...both, release('v2.2.0-rc1', '05-20', '', true)]), '2.2');
  // A tag nobody dated.
  assert.equal(from(both, { extraTags: ['v2.2.0'] }), '2.2');
  // Its own notes settle it, and so does a record that bounds the versions.
  const settled = run([...both, release('v2.2.0', '06-11'), release('v2.2.1', '06-20', fix)]).entry;
  assert.deepEqual([settled.fixed, settled.uncertain_from], [['2.0.9', '2.1.4', '2.2.1'], undefined]);
  const bounded = record([{ version: '2.0.0', lessThan: '2.0.9', status: 'affected' }, { version: '2.1.0', lessThan: '2.1.4', status: 'affected' }]);
  assert.equal(from([...both, release('v2.2.0', '06-11')], { cveRecord: bounded }), undefined);
});

test('a branch in doubt does not excuse a record that contradicts the notes', () => {
  const affected = record([{ version: '2.0.0', lessThan: '2.0.9', status: 'affected' }, { version: '2.1.0', lessThan: '2.1.4', status: 'affected' }]);
  assert.equal(run([...base, release('v2.0.9', '06-01', fix)], { cveRecord: affected }).reason, 'record_disagrees');
});

const upTo209 = { version: '2.0.0', lessThan: '2.0.9', status: 'affected' };
const open21 = [...base, release('v2.0.9', '06-01', fix)];

test('a record lifts the doubt only when it leaves nothing open', () => {
  const from = (...args) => run(open21, { cveRecord: record(...args) }).entry.uncertain_from;
  assert.equal(from([upTo209]), undefined);
  assert.equal(from([upTo209, { version: '2.1.0', lessThan: '*', status: 'affected' }]), '2.1');
  assert.equal(from([upTo209, { version: '>= 2.1.0', status: 'affected' }]), '2.1');
  assert.equal(from([upTo209], { defaultStatus: 'affected' }), '2.1');
  assert.equal(from([upTo209], { defaultStatus: 'unknown' }), '2.1');
  assert.equal(from([upTo209, { version: '2.1.0', lessThan: '2.2.0', status: 'unaffected' }], { defaultStatus: 'affected' }), undefined);
  assert.equal(leavesOpen({ versions: [upTo209, { version: '2.1', status: 'affected' }] }, '2.1.4'), true);
  // An open range above the branch does not reach it.
  assert.equal(leavesOpen({ versions: [upTo209, { version: '3.0.0', lessThan: '*', status: 'affected' }] }, '2.1.0'), false);
});

test('a record that holds a branch affected from here on keeps the doubt, however late the branch', () => {
  const from = (...args) => run([...open21, release('v2.1.4', '06-01', fix), release('v2.2.0', '09-01')], { cveRecord: record(...args) }).entry.uncertain_from;
  assert.equal(from([{ version: '2.2.0', lessThan: '*', status: 'affected' }]), '2.2');
  assert.equal(from([], { defaultStatus: 'affected' }), '2.2');
  assert.equal(from([{ version: '2.3.0', lessThan: '*', status: 'affected' }]), undefined);
  assert.equal(from([], { defaultStatus: 'unknown' }), undefined);
});

test('a record says nothing of a branch it is older than, or that has no stable release', () => {
  const from = (releases, at) => run([...base, release('v2.0.9', '06-01', fix), release('v2.1.4', '06-01', fix), ...releases], { cveRecord: record([upTo209, { version: '2.1.0', lessThan: '2.1.4', status: 'affected' }], {}, at) }).entry.uncertain_from;
  assert.equal(from([release('v2.2.0', '06-20')], '2026-06-05'), '2.2');
  assert.equal(from([release('v2.2.0', '06-20')], '2026-06-21'), undefined);
  assert.equal(from([release('v2.2.0-rc1', '05-20', '', true)], '2026-12-01'), '2.2');
  assert.equal(from([release('v2.2.0', '05-20', '', true)], '2026-12-01'), '2.2');
});

test('a higher version of the same branch, out before the fix, holds the entry back', () => {
  const wide = { ...product, branches: ['2'] };
  const fixed = [release('v2.18.0', '01-01'), release('v2.18.3', '06-01', fix)];
  const reason = (releases, options) => run([...fixed, ...releases], { product: wide, ...options }).reason;
  assert.equal(reason([release('v2.19.0', '05-01')]), 'higher_version_before_fix');
  assert.equal(reason([release('v2.19.0-rc1', '05-01', '', true), release('v2.19.0', '09-01')]), 'higher_version_before_fix');
  assert.equal(reason([], { extraTags: ['v2.19.0'] }), 'higher_version_before_fix');
  assert.equal(reason([], { extraTags: ['v2.19.0'], dates: { 'v2.19.0': '2026-09-01T00:00:00Z' } }), undefined);
  // The page came out in September; the version was cut in May.
  assert.equal(reason([{ ...release('v2.19.0', '09-01'), taggedAt: '2026-05-01T00:00:00Z' }]), 'higher_version_before_fix');
  assert.equal(reason([release('v2.19.0', '09-01')]), undefined);
});

test('a higher line of the same branch, opened just after the fix, holds the entry back unless the record settles it', () => {
  const wide = { ...product, branches: ['2'] };
  const read = (day, cveRecord, version = 'v2.18.3') => run([release('v2.17.0', '01-01'), release(version, '06-01', fix), release('v2.19.0', day)], { product: wide, cveRecord }).reason;
  const settled = (at) => record([{ version: '2.0.0', lessThan: '2.18.3', status: 'affected' }], {}, at);
  assert.equal(read('06-11'), 'higher_line_after_fix');
  assert.equal(read('07-15'), undefined);
  assert.equal(read('06-11', settled('2026-06-20')), undefined);
  assert.equal(read('06-11', settled('2026-06-05')), 'higher_line_after_fix');
  // The fix opens its own line: the next one follows it.
  assert.equal(read('06-11', record(), 'v2.18.0'), undefined);
});

test('a tag without a release dates its branch, even when a later release exists', () => {
  const releases = [...open21, release('v2.1.4', '06-01', fix), release('v2.2.1', '09-01')];
  const from = (options) => run(releases, options).entry.uncertain_from;
  assert.equal(from({}), undefined);
  assert.equal(from({ extraTags: ['v2.2.0'] }), '2.2');
  assert.equal(from({ extraTags: ['v2.2.0-rc1'], dates: { 'v2.2.0-rc1': '2026-05-20T00:00:00Z' } }), '2.2');
  assert.equal(from({ extraTags: ['v2.2.0'], dates: { 'v2.2.0': '2026-08-20T00:00:00Z' } }), undefined);
});

test('a fix that opens its branch is compared with the branch below: Consul 2.1.0, fixed in 2.0.3 for CVE.org', () => {
  const releases = [release('v2.0.0', '01-01'), release('v2.0.3', '03-01'), release('v2.1.0', '06-01', fix)];
  const below = (upper) => run(releases, { cveRecord: record([{ version: '2.0.0', lessThan: upper, status: 'affected' }]) });
  assert.equal(below('2.0.3').reason, 'record_disagrees');
  assert.ok(below('2.1.0').entry);
  // The notes fix the branch below too: both may be right.
  const both = [release('v2.0.0', '01-01'), release('v2.0.9', '06-01', fix), release('v2.0.10', '07-01'), release('v2.1.0', '06-02', fix)];
  assert.deepEqual(run(both, { cveRecord: record([upTo209]) }).entry.fixed, ['2.0.9', '2.1.0']);
});

test('a doubt ends for a reason, or stays', () => {
  const history = historyOf(product, base, base.map(({ tag }) => tag));
  assert.equal(whyLifted('2.1', { fixed: ['2.0.9', '2.1.4'] }, [], history), 'settled_by_notes');
  assert.equal(whyLifted('2.1', { fixed: ['2.0.9'] }, ['2.1'], history), 'settled_by_record');
  assert.equal(whyLifted('2.2', { fixed: ['2.0.9'] }, [], history), 'branch_gone');
  assert.equal(whyLifted('2.1', { fixed: ['2.0.9'] }, [], history), null);
});

test('the ways a CVE record writes versions', () => {
  const says = (item, version) => statusInBlock({ versions: [{ status: 'affected', ...item }] }, version);
  assert.equal(says({ version: '>= 2.1.0, < 2.1.5' }, '2.1.4'), 'affected');
  assert.equal(says({ version: '>= 2.1.0, < 2.1.5' }, '2.1.5'), null);
  assert.equal(says({ version: '8.4.0-8.4.12' }, '8.4.12'), 'affected');
  assert.equal(says({ version: '8.2.*', lessThan: '8.2.35' }, '8.2.34'), 'affected');
  assert.equal(says({ version: '0', lessThan: '5.2.27.RELEASE' }, '5.2.27'), null);
  // The numbers cannot place the suffix: 11.6.0 stays affected.
  assert.equal(says({ version: '11.6.0', lessThan: '11.6.0+security-01' }, '11.6.0'), 'affected');
  // No upper bound: the record says nothing of where the fix is.
  assert.equal(says({ version: '0', lessThan: '*' }, '2.1.4'), null);
  assert.equal(says({ version: '2.1.0' }, '2.1.4'), null);
  assert.equal(says({ version: 'all before June' }, '2.1.4'), 'unreadable');
  assert.equal(statusInBlock({ versions: [{ version: '2.0.0', lessThan: '3.0.0', status: 'affected', changes: [{ at: '2.1.4', status: 'unaffected' }] }] }, '2.1.4'), 'unaffected');
});
