import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { decompress, parse } from '../src/feed.mjs';
import { verdict } from '../src/verdict.mjs';
import { branchIsNewer, branchOf, compareVersions, inBranch } from '../src/versions.mjs';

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
    assert.equal(verdict(entry, example.branch, example.installed), example.verdict, JSON.stringify(example));
  }
});

test('from uncertain_from on, a branch without a fixed version is never cleared', () => {
  const entry = { status: 'confirmed', fixed: ['12.9.3'], uncertain_from: '13.5' };
  const read = (branch, installed) => verdict(entry, branch, installed);
  assert.deepEqual([read('12.10', '12.10.0'), read('13.4', '13.4.9'), read('13.5', '13.5.0'), read('13.10', '13.10.0'), read('14', '14.0.0')],
    ['not_concerned', 'not_concerned', 'to_confirm', 'to_confirm', 'to_confirm']);
  // A reader that cuts its branches shorter: 13 holds 13.5.
  assert.equal(read('13', '13.2.0'), 'to_confirm');
  assert.deepEqual([read('12.9', '12.9.2'), read('12.9', '12.9.3')], ['affected', 'fixed']);
});

test('two fixed versions in one branch of the reader: the later one counts', () => {
  const entry = { status: 'confirmed', fixed: ['3.9.1', '3.10.1'] };
  assert.equal(verdict(entry, '3', '3.9.5'), 'affected');
  assert.equal(verdict(entry, '3', '3.10.1'), 'fixed');
});
