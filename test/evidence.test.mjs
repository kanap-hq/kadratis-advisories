import assert from 'node:assert/strict';
import test from 'node:test';
import { isProduct, problemInAdvisory, PROBLEMS } from '../src/evidence.mjs';
import { quotes } from '../src/quotes.mjs';
import { entryFromPage, quotable, versionsKept } from '../src/reading.mjs';

/** An invented vendor, whose page has the form of the real ones: a table for each product, its cells apart by spaces. */
const gateway = { name: 'Acme Gateway', cve_names: [['Acme Networks', 'Acme Secure Gateway (AGW) Software']], cpe_products: [], branches: ['10.1', '9.24', '9.22', '9.20', '7.4'], called: ['Acme Secure AGW Software'] };
const text = `Fixed Releases
  Acme Secure AGW Software Release  First Fixed Release    9.18 and earlier  Migrate to a fixed release.    9.20  9.20.4.54    9.22  Hot fix: 9.22.3-HZ-3 9.22.4 (Jan 2027)    9.24.10 and earlier  9.24.11    10.1  10.1.0
  Acme Agent Release  First Fixed Release    7.4  7.4.13
The fix is distributed to all Acme Secure AGW Software releases through an updated version of the Anti-Spam engine.
Anti-Spam versions 3.13.3 and later contain the fix. Releases 9.20.4.54 and 9.24.11 are not affected by anything else.`;
const CVE = 'CVE-2026-1000';
const page = { cve: CVE, product: gateway, sections: ['Summary\nSeveral products are vulnerable.', text], affected: ['9.18.4', '9.20.4', '9.20.4.10', '9.22.3', '9.24.10', '7.4.2'], others: ['Acme Agent'] };
const AGW = 'Acme Secure AGW Software';
const problem = (version, passage, subject = AGW, over = {}) => problemInAdvisory({ version, subject, passage }, { ...page, ...over });

test('an advisory: the version of the right product, in its branch, after the affected ones', () => {
  assert.equal(problem('9.20.4.54', '9.20 9.20.4.54'), null);
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11'), null);
  const read = (...list) => {
    const { fixed, left, problem: why } = versionsKept({ verdict: 'fixed', releases: list.map(([version, passage]) => ({ version, subject: AGW, passage })) }, page);
    return why ?? { fixed, left };
  };
  assert.deepEqual(read(['9.24.11', '9.24.10 and earlier 9.24.11'], ['9.20.4.54', '9.20 9.20.4.54']), { fixed: ['9.20.4.54', '9.24.11'], left: {} });
  // The vendor lists nothing in 10.1: this one is left out, and the others stay.
  assert.deepEqual(read(['10.1.0', '10.1 10.1.0'], ['9.24.11', '9.24.10 and earlier 9.24.11']), { fixed: ['9.24.11'], left: { '10.1.0': 'unlisted' } });
  assert.equal(read(['10.1.0', '10.1 10.1.0']), 'unlisted');
  // A version still to come: the model misread, and nothing it says is kept.
  assert.equal(read(['9.20.4.54', '9.20 9.20.4.54'], ['9.22.4', '9.22 Hot fix: 9.22.3-HZ-3 9.22.4']), 'wording');
  // Twice the same one, as for two devices, is one version.
  assert.deepEqual(read(['9.20.4.54', '9.20 9.20.4.54'], ['9.20.4.54', '9.20 9.20.4.54']), { fixed: ['9.20.4.54'], left: {} });
});

test('an advisory: the entry quotes the CVE, the product and each row, as the page has them', () => {
  const answer = { verdict: 'fixed', releases: [['9.24.11', '9.24.10 and earlier 9.24.11'], ['9.20.4.54', '9.20 9.20.4.54']].map(([version, passage]) => ({ version, subject: `${AGW} Release First Fixed Release`, passage })) };
  const one = { ...page, productKey: 'acme-gateway', page: { url: 'https://acme.test/1', cves: [CVE], sections: page.sections } };
  const { entry, left } = entryFromPage(answer, one);
  assert.deepEqual([entry, left], [{ cve: CVE, product: 'acme-gateway', fixed: ['9.20.4.54', '9.24.11'], status: 'confirmed', method: 'ai_reading', source_url: 'https://acme.test/1', quote: `${CVE} […] ${AGW} Release […] 9.20 9.20.4.54 […] 9.24.10 and earlier 9.24.11`, uncertain_from: '9.25' }, {}]);
  assert.ok(quotes(quotable(one.page), entry.quote));
  assert.deepEqual(entryFromPage({ ...answer, verdict: 'unclear' }, one), {});
});

test('an advisory: a version that no affected one reads as fixed against', () => {
  const kept = (rows, affected) => {
    const sections = [`${AGW} Release  First Fixed Release\n${rows.map(([branch, version]) => `  ${branch}  ${version}`).join('\n')}`];
    const { fixed, left, problem: why } = versionsKept({ releases: rows.map(([branch, version]) => ({ version: version.replace(/ ?[[*].*$/, ''), subject: AGW, passage: `${branch} ${version}` })) }, { ...page, sections, affected });
    return why ?? { fixed, left };
  };
  // A hot fix out of the line of the releases: 9.24.1.155 is affected, and reads after 9.24.1.27.
  assert.deepEqual(kept([['9.20', '9.20.4.54'], ['9.24', '9.24.1.27']], ['9.20.4.10', '9.24.1.2', '9.24.1.155']), { fixed: ['9.20.4.54'], left: { '9.24.1.27': 'overtaken' } });
  // Each line of releases has its fix, in one branch.
  assert.deepEqual(kept([['9.24.1', '9.24.1.27'], ['9.24.10', '9.24.10.1']], ['9.24.1.2', '9.24.10']), { fixed: ['9.24.10.1'], left: { '9.24.1.27': 'overtaken' } });
  // The numbers of the vendor: the last one decides, between two versions written alike.
  assert.deepEqual(kept([['15', '15SU5'], ['16', '16.0(1)SU2']], ['15SU4', '15SU4a', '14SU5']), { fixed: ['15SU5'], left: { '16.0(1)SU2': 'unlisted' } });
  assert.deepEqual(kept([['3.3', '3.3 Patch 12'], ['3.5', '3.5 Patch 4 [2]']], ['3.3 Patch 11', '3.5 Patch 3']), { fixed: ['3.3 Patch 12'], left: { '3.5 Patch 4': 'noted' } });
  // The footnote itself, under the table, is not a mark on the last version.
  const table = [`${AGW}  9.24*  9.24.11\n*The last one supported.`];
  assert.equal(problem('9.24.11', '9.24* 9.24.11', AGW, { sections: table }), null);
  // Next to digits and dots, one written otherwise would take the branches away from all.
  assert.deepEqual(kept([['17.12', '17.12.8'], ['17.18', '17.18.4a']], ['17.12.7', '17.18.3a']).fixed, ['17.12.8']);
  assert.equal(kept([['X15', 'X15.5.20']], ['X15.5.20', 'X15.5.4']), 'version');
});

test('an advisory: the engine that runs in the product has its own versions', () => {
  // Whatever name the model gives it, and even when it takes the name of the product from the sentence before.
  const passage = 'Anti-Spam versions 3.13.3 and later contain the fix.';
  assert.equal(problem('3.13.3', passage), 'unlisted');
  assert.equal(problem('3.13.3', passage, 'Anti-Spam'), 'product');
  assert.equal(problem('3.13.3', passage, ''), 'product');
});

test('an advisory: the product next to it on the page has its own table', () => {
  assert.equal(problem('7.4.13', '7.4 7.4.13', 'Acme Agent'), 'product');
  // The name of the right product, taken from the table above.
  assert.equal(problem('7.4.13', '7.4 7.4.13'), 'product');
  assert.equal(problem('7.4.13', '7.4 7.4.13', 'Acme Gateway'), 'product');
});

test('an advisory: a name cut short is another product', () => {
  const cut = (title, subject) => problem('9.24.11', '9.24 9.24.11', subject, { sections: [`See below.\n  ${title}  First Fixed Release    9.24  9.24.11`] });
  assert.equal(cut('Acme Secure AGW Software Release', 'Acme Secure AGW Software Release'), null);
  assert.equal(cut('Acme Secure AGW Software Release', 'Acme Secure AGW'), null);
  assert.equal(cut('Probe on Acme Secure AGW Software Release', 'Acme Secure AGW Software Release'), 'product');
  assert.equal(cut('Acme Gateway and Web Manager Release', 'Acme Gateway'), 'product');
  assert.equal(cut('Acme Gateway Cloud Release', 'Acme Gateway'), 'product');
  // The model points at the devices above the table: its title, a whole cell on the way to the row, says the product.
  const above = (title) => problem('9.24.11', '9.24 9.24.11', 'Series 9000 Switches', { sections: [`Series 9000 Switches\n  ${title}  First Fixed Release    9.24  9.24.11`] });
  assert.equal(above('Acme Secure AGW Software Release'), null);
  assert.equal(above('Acme Agent Release'), 'product');
  assert.equal(above('Probe on Acme Secure AGW Software Release'), 'product');
  // The title of the next column, copied with the name.
  assert.equal(cut('Acme Gateway Release', 'Acme Gateway Release First Fixed Release'), null);
  assert.equal(cut('Acme Agent Release', 'Acme Agent Release First Fixed Release'), 'product');
  // A title alone on its line, before a sentence.
  assert.equal(cut('Acme Gateway\nThe table lists the releases:', 'Acme Gateway'), null);
});

test('an advisory: words changed, a version cut short, a passage found twice', () => {
  assert.equal(problem('9.20.4.55', '9.20 9.20.4.55'), 'quote');
  assert.equal(problem('9.20.4.54', '9.24.10 and earlier 9.24.11'), 'quote');
  assert.equal(problem('9.20.4', '9.20 9.20.4.54'), 'quote');
  assert.equal(problem('9.20.4', '9.20 9.20.4'), 'quote');
  assert.equal(problem('9.22.3', 'Hot fix: 9.22.3'), 'quote');
  // `X9.24.11` is a number of another kind.
  assert.equal(problem('9.24.11', '9.24 X9.24.11', AGW, { sections: [`${AGW} 9.24 X9.24.11`] }), 'quote');
  assert.equal(problem('9.20.4.54', '9.20.4.54'), 'quote');
  for (const [version, passage] of [['', '9.20 9.20.4.54'], ['9.20.4.54', '']]) assert.equal(problem(version, passage), 'quote');
});

test('an advisory: each vulnerability can have its own versions', () => {
  const two = { sections: [`${AGW} Release  First Fixed Release\nCVE-2026-1001 and CVE-2026-1002:\n  9.24  9.24.11\n${CVE}, CVE-2026-1003\n  9.24  9.24.12\nCVE-2026-10001\n  9.24  9.24.13`] };
  assert.equal(problem('9.24.12', '9.24 9.24.12', AGW, two), null);
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, two), 'cve');
  // A longer number is another CVE.
  assert.equal(problem('9.24.13', '9.24 9.24.13', AGW, two), 'cve');
  // Named in the same cell, or nowhere before the passage.
  assert.equal(problem('9.24.12', `9.24.12 for ${CVE}`, AGW, { sections: [`${AGW}: 9.24.11 for CVE-2026-1001\nand 9.24.12 for ${CVE}`] }), null);
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, { sections: [`${AGW}  9.24  9.24.11\nSee also CVE-2026-1001.`] }), 'cve');
  // A page that names no other one speaks of a single thing.
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, { sections: [`${AGW}  9.24  9.24.11\nSee ${CVE}.`] }), null);
});

test('an advisory: a version still to come, or one that is affected', () => {
  // The passage stops before the date: the page is read further.
  const dated = { sections: [`${AGW} 9.22 9.22.4 (Jan 2027) 9.24 9.24.11 (build 7)`] };
  assert.equal(problem('9.22.4', '9.22 9.22.4', AGW, dated), 'wording');
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, dated), null);
  assert.equal(problem('9.24.10', '9.24.10 and earlier'), 'version');
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11', AGW, { affected: ['9.24.10', '9.24.12'] }), 'overtaken');
  // The vendor's list stops short of the last affected version: the words around it still tell.
  const short = { affected: ['9.24.8'] };
  assert.equal(problem('9.24.10', '9.24.10 and earlier', AGW, short), 'wording');
  for (const words of ['9.24.10 or earlier', '9.24.0 through 9.24.10', 'up to and including 9.24.10', '9.24.10, and prior', '<= 9.24.10']) assert.equal(problem('9.24.10', words, AGW, { ...short, sections: [`${AGW} ${words}: 9.24.11`] }), 'wording', words);
  for (const words of ['versions before 9.24.11', 'prior to 9.24.11', '9.24.11 and later']) assert.equal(problem('9.24.11', words, AGW, { ...short, sections: [`${AGW} ${words}.`] }), null, words);
  // A branch where the vendor lists nothing: nothing confirms the number.
  assert.equal(problem('9.24.11', '9.24.10 and earlier 9.24.11', AGW, { affected: ['9.20.4'] }), 'unlisted');
});

test('an advisory: one column for each vulnerability', () => {
  const sections = [`${AGW} Release  First Fixed Release for CVE-2026-1001  First Fixed Release for ${CVE} and CVE-2026-1003\n  9.20  9.20.4.50  9.20.4.54\n  9.24  9.24.11  Not vulnerable.`];
  const row = '9.20 9.20.4.50 9.20.4.54';
  assert.equal(problem('9.20.4.54', row, AGW, { sections }), null);
  assert.equal(problem('9.20.4.50', row, AGW, { sections }), 'cve');
  assert.equal(problem('9.24.11', '9.24 9.24.11 Not vulnerable.', AGW, { sections }), 'cve');
  // Without the whole row, nothing says which column it is.
  assert.equal(problem('9.20.4.54', '9.20.4.50 9.20.4.54', AGW, { sections }), 'cve');
  // Another part of the page can name the others: this one speaks of all of them.
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, { sections: ['CVE-2026-1001 is another one.', `${AGW}  9.24  9.24.11`] }), null);
  assert.equal(problem('9.24.11', '9.24 9.24.11', AGW, { sections: [`${AGW}  9.24  9.24.11`, `${AGW}  9.24  9.24.11`] }), 'quote');
});

test('an advisory: a column of affected versions, next to that of the fixed ones', () => {
  const titles = `${AGW} Release  Affected Hot Fix Release  First Fixed Release`;
  const rows = ['9.18 and earlier  N/A  Not vulnerable.', '9.20  9.20.4.235  9.20.4.49', '9.24  9.24.10.155\r\n9.24.10.221  9.24.10.26'];
  const table = (list = rows, head = titles) => ({ sections: [`Fixed Releases\r\n        ${[head, ...list].join('      ')}\r\nUpgrade to these releases.`] });
  const at = (version, passage, over = table()) => problem(version, passage, AGW, over);
  assert.deepEqual([at('9.20.4.49', '9.20 9.20.4.235 9.20.4.49'), at('9.24.10.26', '9.24 9.24.10.155 9.24.10.221 9.24.10.26')], [null, null]);
  // The same words, copied as they are, for a version that the title of its column calls affected.
  assert.equal(at('9.20.4.235', '9.20 9.20.4.235 9.20.4.49'), 'version');
  for (const version of ['9.24.10.155', '9.24.10.221']) assert.equal(at(version, '9.24 9.24.10.155 9.24.10.221 9.24.10.26'), 'version');
  assert.equal(at('9.24.10.221', '9.24.10.221 9.24.10.26 Upgrade to these releases.'), 'version');
  // Rows without a number, or that send elsewhere, are not titles. Titles that name a CVE still are.
  assert.equal(at('9.20.4.235', '9.20 9.20.4.235 9.20.4.49', table(['Earlier  N/A  Migrate to a fixed release.', ...rows])), 'version');
  assert.equal(at('9.20.4.235', '9.20 9.20.4.235 9.20.4.49', table(rows, `${titles} for ${CVE}`)), 'version');
  // A row without the columns of its titles proves nothing, nor does a table whose rows are lost.
  assert.equal(at('9.20.4.49', '9.20 9.20.4.49', table(['9.20  9.20.4.49'])), 'version');
  assert.equal(at('9.20.4.49', '9.20 9.20.4.49', { sections: [`${titles}  9.20  9.20.4.49`] }), 'version');
  // The next table has its own titles.
  const next = table([...rows, `${AGW} Release  First Fixed Release`, '10.1  10.1.4']);
  assert.equal(at('10.1.4', '10.1 10.1.4', { ...next, affected: ['10.1.2'] }), null);
});

test('an advisory: two passages that overlap make no quote, and the pass goes on', () => {
  const sections = [`${AGW} Release  First Fixed Release    9.20  9.20.4.54    9.24  9.24.11`];
  const one = { ...page, productKey: 'acme-gateway', page: { url: 'https://acme.test/1', cves: [CVE], sections } };
  const answer = (...rows) => ({ verdict: 'fixed', releases: rows.map(([version, passage]) => ({ version, subject: AGW, passage })) });
  assert.deepEqual(entryFromPage(answer(['9.20.4.54', '9.20 9.20.4.54 9.24'], ['9.24.11', '9.24 9.24.11']), one), { problem: 'quote' });
  assert.deepEqual(entryFromPage(answer(['9.20.4.54', '9.20 9.20.4.54'], ['9.24.11', '9.24 9.24.11']), one).entry.fixed, ['9.20.4.54', '9.24.11']);
});

test('an advisory: a text that is not a version never gets there', () => {
  const read = (version) => problem(version, `15 ${version}`, AGW, { sections: [`${AGW} 15 ${version}: see there`] });
  assert.equal(read('Patch'), 'numbering');
  // Some words can have the form of a version. They compare with none.
  assert.equal(read('a later release of 9.24'), 'unlisted');
});

test('a product is known by its whole name', () => {
  const ios = { name: 'Cisco IOS XE', cve_names: [['Cisco', 'Cisco IOS XE Software']] };
  const mail = { name: 'Cisco Secure Email', cve_names: [['Cisco', 'Cisco Secure Email']] };
  for (const [subject, product] of [['IOS XE', ios], ['Cisco IOS XE Software', ios], ['Cisco IOS or IOS XE Software', ios], ['Acme Agent, and Acme Gateway', gateway], ['gateway', { name: 'Acme Gateway', repository: 'acme/gateway', cve_names: [] }]]) assert.ok(isProduct(subject, product), subject);
  for (const [subject, product] of [['UTD on Cisco IOS XE Software', ios], ['Cisco IOS Software', ios], ['Cisco Secure Email and Web Manager', mail], ['Cisco', mail], ['Software', mail], ['', mail]]) assert.ok(!isProduct(subject, product), subject);
});

test('every problem has its words', () => {
  for (const key of ['quote', 'version', 'unlisted', 'product', 'cve', 'numbering', 'wording', 'incomplete', 'overtaken', 'noted', 'lost']) assert.ok(PROBLEMS[key]);
});
