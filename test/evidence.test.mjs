import assert from 'node:assert/strict';
import test from 'node:test';
import { isProduct, oneLine, problemInAdvisory, PROBLEMS } from '../src/evidence.mjs';
import { versionsKept } from '../src/reading.mjs';

/** An invented vendor, whose page has the form of the real ones: a table for each product, on one line. */
const gateway = { name: 'Acme Gateway', cve_names: [['Acme Networks', 'Acme Secure Gateway (AGW) Software']], cpe_products: [], branches: ['9.24', '9.22', '9.20', '7.4'], called: ['Acme Secure AGW Software'] };
const text = oneLine(`Fixed Releases
  Acme Secure AGW Software Release First Fixed Release
  9.18 and earlier Migrate to a fixed release.
  9.20 9.20.4.54
  9.22 Hot fix: 9.22.3-HZ-3 9.22.4 (Jan 2027)
  9.24.10 and earlier 9.24.11
  Acme Agent Release First Fixed Release
  7.4 7.4.13
  The fix is distributed to all Acme Secure AGW Software releases through an updated version of the Anti-Spam engine.
  Anti-Spam versions 3.13.3 and later contain the fix. Releases 9.20.4.54 and 9.24.11 are not affected by anything else.`);
const page = { product: gateway, text, affected: ['9.18.4', '9.20.4', '9.20.4.10', '9.22.3', '9.24.10', '7.4.2'], others: ['Acme Agent'] };
const AGW = 'Acme Secure AGW Software';
const problem = (version, passage, subject = AGW, over = {}) => problemInAdvisory({ version, subject, passage }, { ...page, ...over });

test('an advisory: the version of the right product, in its branch, after the affected ones', () => {
  assert.equal(problem('9.20.4.54', '9.20 9.20.4.54'), null);
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11'), null);
  const answer = (...list) => ({ verdict: 'fixed', releases: list.map(([version, passage]) => ({ version, subject: AGW, passage })) });
  assert.deepEqual(versionsKept(answer(['9.24.11', '9.24.10 and earlier 9.24.11'], ['9.20.4.54', '9.20 9.20.4.54']), page), { fixed: ['9.20.4.54', '9.24.11'] });
  assert.deepEqual(versionsKept(answer(['9.20.4.54', '9.20 9.20.4.54'], ['9.22.4', '9.22 Hot fix: 9.22.3-HZ-3 9.22.4']), page), { problem: 'wording' });
  assert.deepEqual(versionsKept(answer(['9.20.4.54', '9.20 9.20.4.54'], ['9.20.4.54', '9.20 9.20.4.54']), page), { problem: 'incomplete' });
});

test('an advisory: the engine that runs in the product has its own versions', () => {
  // Whatever name the model gives it, and even when it takes the name of the product from the sentence before.
  const passage = 'Anti-Spam versions 3.13.3 and later contain the fix.';
  assert.equal(problem('3.13.3', passage), 'version');
  assert.equal(problem('3.13.3', passage, 'Anti-Spam'), 'product');
  assert.equal(problem('3.13.3', passage, ''), 'product');
});

test('an advisory: the product next to it on the page has its own table', () => {
  assert.equal(problem('7.4.13', '7.4 7.4.13', 'Acme Agent'), 'product');
  // The name of the right product, taken from the table above.
  assert.equal(problem('7.4.13', '7.4 7.4.13'), 'product');
  assert.equal(problem('7.4.13', '7.4 7.4.13', 'Acme Gateway'), 'product');
});

test('an advisory: words changed, a version cut short, a passage found twice', () => {
  assert.equal(problem('9.20.4.55', '9.20 9.20.4.55'), 'quote');
  assert.equal(problem('9.20.4.54', '9.24.10 and earlier 9.24.11'), 'quote');
  assert.equal(problem('9.20.4', '9.20 9.20.4.54'), 'quote');
  assert.equal(problem('9.20.4', '9.20 9.20.4'), 'quote');
  assert.equal(problem('9.22.3', 'Hot fix: 9.22.3'), 'quote');
  // `X9.24.11` is a number of another kind.
  assert.equal(problem('9.24.11', '9.24 X9.24.11', AGW, { text: `${AGW} 9.24 X9.24.11` }), 'quote');
  assert.equal(problem('9.20.4.54', '9.20.4.54'), 'quote');
  for (const [version, passage] of [['', '9.20 9.20.4.54'], ['9.20.4.54', '']]) assert.equal(problem(version, passage), 'quote');
});

test('an advisory: a version still to come, or one that is affected', () => {
  // The passage stops before the date: the page is read further.
  const dated = { text: `${AGW} 9.22 9.22.4 (Jan 2027) 9.24 9.24.11 (build 7)` };
  assert.equal(problem('9.22.4', '9.22 9.22.4', AGW, dated), 'wording');
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, dated), null);
  assert.equal(problem('9.24.10', '9.24.10 and earlier'), 'version');
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11', AGW, { affected: ['9.24.10', '9.24.12'] }), 'version');
  // The vendor's list stops short of the last affected version: the words around it still tell.
  const short = { affected: ['9.24.8'] };
  assert.equal(problem('9.24.10', '9.24.10 and earlier', AGW, short), 'wording');
  for (const words of ['9.24.10 or earlier', '9.24.0 through 9.24.10', 'up to and including 9.24.10', '9.24.10, and prior', '<= 9.24.10']) assert.equal(problem('9.24.10', words, AGW, { ...short, text: `${AGW} ${words}: 9.24.11` }), 'wording', words);
  for (const words of ['versions before 9.24.11', 'prior to 9.24.11', '9.24.11 and later']) assert.equal(problem('9.24.11', words, AGW, { ...short, text: `${AGW} ${words}.` }), null, words);
  // A branch where the vendor lists nothing, and one the catalog does not have: nothing confirms the number.
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11', AGW, { affected: ['9.20.4'] }), 'version');
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11', AGW, { product: { ...gateway, branches: ['9.22', '9.20'] } }), 'version');
});

test('a version that readers of the feed cannot read never gets there', () => {
  for (const version of ['15SU5', 'X15.5.20', '3.3 Patch 12', '9.4(5a)']) assert.equal(problem(version, `15 ${version}`, AGW, { text: `${AGW} 15 ${version} and later` }), 'numbering');
});

test('a product is known by its whole name', () => {
  const ios = { name: 'Cisco IOS XE', cve_names: [['Cisco', 'Cisco IOS XE Software']] };
  const mail = { name: 'Cisco Secure Email', cve_names: [['Cisco', 'Cisco Secure Email']] };
  for (const [subject, product] of [['IOS XE', ios], ['Cisco IOS XE Software', ios], ['Cisco IOS or IOS XE Software', ios], ['Acme Agent, and Acme Gateway', gateway], ['gateway', { name: 'Acme Gateway', repository: 'acme/gateway', cve_names: [] }]]) assert.ok(isProduct(subject, product), subject);
  for (const [subject, product] of [['UTD on Cisco IOS XE Software', ios], ['Cisco IOS Software', ios], ['Cisco Secure Email and Web Manager', mail], ['Cisco', mail], ['Software', mail], ['', mail]]) assert.ok(!isProduct(subject, product), subject);
});

test('every problem has its words', () => {
  for (const key of ['quote', 'version', 'product', 'numbering', 'wording', 'incomplete']) assert.ok(PROBLEMS[key]);
});
