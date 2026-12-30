import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { decompress, parse } from '../src/feed.mjs';
import { verdict } from '../src/verdict.mjs';
import { branchIsNewer, branchOf, compareLastNumber, compareVersions, inBranch } from '../src/versions.mjs';

test('versions compare number by number', () => {
  assert.ok(compareVersions('13.10.0', '13.9.9') > 0);
  assert.equal(compareVersions('13.2', '13.2.0'), 0);
  assert.ok(inBranch('13.2.9', '13.2') && !inBranch('13.20.1', '13.2'));
  assert.ok(branchIsNewer('25', '24.24.0') && !branchIsNewer('24', '24.24.0'));
});

test('a branch is cut as the catalog cuts the product', () => {
  assert.equal(branchOf('24.3.0', ['26', '25', '24']), '24');
  assert.equal(branchOf('26.1.3', ['29', '28', '26.1', '26.0']), '26.1');
  assert.equal(branchOf('30.0.1', ['29', '28', '26.1', '26.0']), '30');
  assert.equal(branchOf('13.4.1', ['13.2', '13.1']), '13.4');
  assert.equal(branchOf('9.4.58', ['12.1', '12.0', '11', '10', '9.4']), '9.4');
});

test('every example of FORMAT.md reads as written', () => {
  const read = (name) => readFileSync(new URL(`../example/${name}`, import.meta.url));
  const feed = parse(decompress(read('feed.json.gz')));
  for (const example of JSON.parse(read('verdicts.json'))) {
    const entry = feed.fixes.find((fix) => fix.cve === example.cve && fix.product === example.product);
    assert.equal(verdict(entry, example.branch, example.installed, { branchReleased: example.branch_released, generatedAt: feed.generated_at }), example.verdict, JSON.stringify(example));
  }
});

test('without a branch to read, the last number decides between two versions written alike', () => {
  for (const { fixed, uncertain_from, branch, installed, verdict: expected } of JSON.parse(readFileSync(new URL('../example/last-number.json', import.meta.url)))) {
    const entry = { status: 'confirmed', fixed, ...(uncertain_from && { uncertain_from }) };
    assert.equal(verdict(entry, branch, installed, { branchReleased: '2024-01-01', generatedAt: '2026-12-26T10:00:00Z' }), expected, `${fixed} ${installed}`);
    assert.equal(verdict({ ...entry, status: 'to_confirm' }, branch, installed), 'to_confirm');
  }
  for (const nothing of [null, undefined, '', 'latest']) assert.equal(verdict({ status: 'confirmed', fixed: ['15SU5'] }, null, nothing), 'to_confirm');
  // Both forms in one entry: the branch, when there is one, no longer counts for the digits and dots.
  assert.equal(verdict({ status: 'confirmed', fixed: ['2.1.4', '15SU5'] }, '2.1', '2.1.3'), 'to_confirm');
  assert.equal(verdict({ status: 'confirmed', fixed: ['2.1.4', '15SU5'] }, null, '2.1.3'), 'affected');
  assert.ok(compareLastNumber('9.16\\(4\\)', '9.16(5)') < 0);
});

test('from uncertain_from on, a branch without a fixed version is never cleared', () => {
  const entry = { status: 'confirmed', fixed: ['12.9.3'], uncertain_from: '13.5' };
  const read = (branch, installed) => verdict(entry, branch, installed, { branchReleased: '2026-01-01', generatedAt: '2026-12-26T10:00:00Z' });
  assert.deepEqual([read('12.10', '12.10.0'), read('13.4', '13.4.9'), read('13.5', '13.5.0'), read('13.10', '13.10.0'), read('14', '14.0.0')],
    ['not_concerned', 'not_concerned', 'to_confirm', 'to_confirm', 'to_confirm']);
  // A reader that cuts its branches shorter: 13 holds 13.5.
  assert.equal(read('13', '13.2.0'), 'to_confirm');
  assert.deepEqual([read('12.9', '12.9.2'), read('12.9', '12.9.3')], ['affected', 'fixed']);
});

test('an installed version outside its branch, or unreadable, is never cleared', () => {
  const read = (fixed, branch, installed) => verdict({ status: 'confirmed', fixed: [fixed] }, branch, installed, { branchReleased: '2026-01-01', generatedAt: '2026-12-26T10:00:00Z' });
  for (const [fixed, branch, installed] of [
    ['1.30.5', '1.30', '2:1.30.0-1'], ['1.30.5', '2', '2:1.30.0-1'], ['13.2.9', '13.2', '2024-05-01'], ['13.2.9', '13.5', '13.2.1'], ['13.2.9', '13.2', '13'],
    ['13.2.9', '13.2', '13.20.1'], ['13.2.9', '13.2', '13.2.9.0.0.0.1'], ['13.2.9', '13.2', '13.2.1234567890'],
  ]) assert.equal(read(fixed, branch, installed), 'to_confirm', installed);
  assert.deepEqual([' 13.2.9 ', 'v13.2.9', 'V13.2.10-1ubuntu2'].map((installed) => read('13.2.9', '13.2', installed)), ['fixed', 'fixed', 'fixed']);
});

test('a newer branch is cleared only when it was out the day before the feed was written', () => {
  const read = (branchReleased, generatedAt = '2026-12-26T10:00:00Z') => verdict({ status: 'confirmed', fixed: ['13.2.9'] }, '13.5', '13.5.0', { branchReleased, generatedAt });
  assert.deepEqual(['2026-12-25', '2026-12-26', '2026-12-27T00:00:00Z', undefined, 'soon'].map((day) => read(day)), ['not_concerned', 'to_confirm', 'to_confirm', 'to_confirm', 'to_confirm']);
  assert.equal(read('2026-01-01', ''), 'to_confirm');
  // An offset counts, and an incomplete date is an unknown one.
  assert.deepEqual(['2026-12-26T01:00:00+02:00', '2026-12-25T23:00:00-02:00', '2026-12-25T10:00:00', '2026-12', '2026', '2026-13-01'].map((day) => read(day)),
    ['not_concerned', 'to_confirm', 'to_confirm', 'to_confirm', 'to_confirm', 'to_confirm']);
});

test('two fixed versions in one branch of the reader: the later one counts', () => {
  const entry = { status: 'confirmed', fixed: ['3.9.1', '3.10.1'] };
  assert.equal(verdict(entry, '3', '3.9.5'), 'affected');
  assert.equal(verdict(entry, '3', '3.10.1'), 'fixed');
});
