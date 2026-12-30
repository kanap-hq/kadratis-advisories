import assert from 'node:assert/strict';
import test from 'node:test';
import { checkAgainstPages, questionsOn, readPages, splitByPages } from '../src/advisories.mjs';
import { checkContinuity, checkProducts, checkVolume, stillRead } from '../src/checks.mjs';
import { affectedOn, pageOf, readCisco, SINCE } from '../src/cisco.mjs';
import { whyLifted } from '../src/entries.mjs';
import { hold } from '../src/failing.mjs';
import { parse, serialize } from '../src/feed.mjs';
import { merge } from '../src/merge.mjs';
import { readProducts } from '../src/products.mjs';
import { quotable, readerWith } from '../src/reading.mjs';
import { verdict } from '../src/verdict.mjs';

// The form of the vendor's files, with invented products, versions and advisories.
const [ONE, TWO] = ['CVE-2026-1000', 'CVE-2026-1001'];
const NOW = '2026-12-30T00:00:00Z';
const settings = { enabled: true, model: 'claude-sonnet-5-6', effort: 'high', per_pass: 20 };
const products = {
  gate: { name: 'Cisco Gate', advisories: 'cisco', called: ['Secure Gate'], cve_names: [['Cisco', 'Cisco Gate Software']], cpe_products: [] },
  phone: { name: 'Cisco Phone', advisories: 'cisco', called: [], cve_names: [['Cisco', 'Cisco Phone Manager']], cpe_products: [] },
};
const address = (id) => `https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/${id}`;
const FIXED = 'For more information, see here ["https://www.example.test/how"].\n    Cisco Secure Gate Release  First Fixed Release    7.4  7.4.9    10.0  10.0.3<sup>1</sup>\nCisco Phone Release  First Fixed Release    15  15SU5    16  Migrate to a fixed release.';

function documentOf(id, { cves = [ONE, TWO], fixed = FIXED, held = { [ONE]: ['7.4.8', '10.0.2', '15SU4'], [TWO]: ['7.4.7'] } } = {}) {
  const family = { '7': 'Cisco Gate Software', '10': 'Cisco Gate Software', '15': 'Cisco Phone Manager' };
  const versions = [...new Set(Object.values(held).flat())];
  const branch = (version) => ({ category: 'product_family', name: family[/^\d+/.exec(version)[0]], branches: [{ category: 'product_version', name: version, product: { name: version, product_id: `P-${version}` } }] });
  return {
    document: {
      title: 'Gate <sup>&reg;</sup> Things', tracking: { id, initial_release_date: '2026-12-10T16:00:00+00:00' }, references: [{ category: 'self', url: address(id) }],
      notes: [{ category: 'summary', title: 'Summary', text: 'Two vulnerabilities.' }, { category: 'general', title: 'Fixed Software', text: fixed }, { category: 'general', title: 'Source', text: 'Found inside.' }, { category: 'legal_disclaimer', title: 'Legal Disclaimer', text: 'As is.' }],
    },
    product_tree: { branches: [{ category: 'vendor', name: 'Cisco', branches: versions.map(branch) }], relationships: [{ product_reference: 'P-7.4.8', full_product_name: { product_id: 'P-7.4.8:BOX', name: '7.4.8 on a box' } }] },
    vulnerabilities: cves.map((cve) => ({ cve, product_status: { known_affected: (held[cve] ?? []).map((version) => (version === '7.4.8' ? 'P-7.4.8:BOX' : `P-${version}`)) } })),
  };
}
const recordOf = (cve, { names = ['Cisco Gate Software', 'Cisco Phone Manager'], version = '7.4.6', state = 'PUBLISHED' } = {}) => ({ cveMetadata: { cveId: cve, state }, containers: { cna: { affected: names.map((product) => ({ vendor: 'Cisco', product, versions: [{ version, status: 'affected' }, { version: '7.4.1', status: 'unaffected' }] })) } } });

/** What the NVD, Cisco and CVE.org would answer. */
function world({ ids = { [ONE]: ['cisco-sa-gate-Ab1'], [TWO]: ['cisco-sa-gate-Ab1'] }, documents = { 'cisco-sa-gate-Ab1': documentOf('cisco-sa-gate-Ab1') }, records = {} } = {}) {
  const asked = [];
  const fetchJson = async (url) => {
    asked.push(url);
    if (!url.includes('nvd.nist.gov')) return documents[/\/([^/]+)\/csaf\/\1\.json$/.exec(url)?.[1]] ?? null;
    const [from, to] = ['pubStartDate', 'pubEndDate'].map((name) => new URL(url).searchParams.get(name));
    const vulnerabilities = Object.entries(ids).filter(() => from <= '2026-12-10' && '2026-12-10' < to).map(([id, list]) => ({ cve: { id, published: '2026-12-10T16:00:00.000', references: [...list.map((each) => ({ url: address(each) })), { url: 'https://other.test/cisco-sa-x' }] } }));
    return { totalResults: vulnerabilities.length, vulnerabilities };
  };
  return { asked, list: fetchJson, read: (over = {}) => readCisco(products, Date.parse(NOW), { fetchJson, recordOf: async (cve) => (cve in records ? records[cve] : recordOf(cve)), pause: 0, ...over }) };
}

test('the list comes from the NVD, window by window, and each page from the vendor\'s own data', async () => {
  const { asked, read } = world();
  const { pages: [page, ...others], records } = await read();
  assert.equal(others.length, 0);
  assert.deepEqual([page.id, page.url, page.title, page.cves], ['cisco-sa-gate-Ab1', address('cisco-sa-gate-Ab1'), 'Gate  [&reg;] Things', [ONE, TWO]]);
  assert.deepEqual([...records.keys()], [ONE, TWO]);
  // What says nothing of the versions is not read, a link loses its address, and a mark is set apart.
  assert.deepEqual(page.sections, ['Summary\nTwo vulnerabilities.', `Fixed Software\n${FIXED.replace(' ["https://www.example.test/how"]', '').replace('<sup>1</sup>', ' [1]')}`]);
  // A version on one device is the version.
  assert.deepEqual(page.held.get(ONE), [{ family: 'Cisco Gate Software', version: '7.4.8' }, { family: 'Cisco Gate Software', version: '10.0.2' }, { family: 'Cisco Phone Manager', version: '15SU4' }]);
  const windows = asked.filter((url) => url.includes('nvd')).map((url) => ['pubStartDate', 'pubEndDate'].map((name) => new URL(url).searchParams.get(name)));
  assert.deepEqual([windows[0][0], windows.length], [`${SINCE}T00:00:00.000`, 2]);
  assert.ok(windows[0][1] < windows[1][0] && windows[1][1] < NOW);
  assert.ok(asked.includes('https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-gate-Ab1/csaf/cisco-sa-gate-Ab1.json'));
});

test('an outage of the list or of the pages stops the source, a single wrong address does not', async () => {
  await assert.rejects(world({ ids: {} }).read(), /lists no advisory/);
  await assert.rejects(world().read({ fetchJson: async () => ({ totalResults: 2, vulnerabilities: [] }) }), /whole list/);
  const { read } = world({ ids: { [ONE]: ['cisco-sa-gate-Ab1'], [TWO]: ['cisco-sa-gone-1'] } });
  assert.equal((await read()).pages.length, 1);
  const ids = Object.fromEntries([1000, 1001, 1002, 1003, 1004].map((n) => [`CVE-2026-${n}`, [`cisco-sa-gone-${n}`]]));
  await assert.rejects(world({ ids }).read(), /no page for 5 of its 5/);
  await assert.rejects(world({ documents: { 'cisco-sa-gate-Ab1': documentOf('cisco-sa-other-1') } }).read(), /another advisory/);
  // No product of ours: Cisco is not even asked.
  const stranger = world({ records: Object.fromEntries([ONE, TWO].map((cve) => [cve, recordOf(cve, { names: ['Cisco Lamp'] })])) });
  assert.equal((await stranger.read()).pages.length, 0);
  assert.ok(stranger.asked.every((url) => url.includes('nvd')));
});

test('Cisco knows who asks, and a refusal stops there', async (t) => {
  const asked = [];
  t.mock.method(globalThis, 'fetch', async (url, { headers }) => {
    asked.push([new URL(url).hostname, headers['user-agent']]);
    if (!url.includes('nvd')) return new Response('', { status: 403 });
    return Response.json(await world().list(url));
  });
  await assert.rejects(readCisco(products, Date.parse(NOW), { recordOf: async (cve) => recordOf(cve), pause: 0 }), /Cisco answered 403/);
  assert.deepEqual(asked, [['services.nvd.nist.gov', undefined], ['services.nvd.nist.gov', undefined], ['sec.cloudapps.cisco.com', 'kadratis-advisories']]);
});

test('one question for each CVE and each product, with the versions held as affected on either side', async () => {
  const found = await world().read();
  const { questions, aside } = questionsOn(found, products);
  assert.deepEqual(questions.map(({ cve, productKey, affected }) => [cve, productKey, affected]), [
    [ONE, 'gate', ['7.4.8', '10.0.2', '7.4.6']], [ONE, 'phone', ['15SU4', '7.4.6']], [TWO, 'gate', ['7.4.7', '7.4.6']], [TWO, 'phone', ['7.4.6']],
  ]);
  assert.deepEqual([aside, questions[0].others], [[], ['Cisco Phone Manager', 'Cisco Phone']]);
  assert.deepEqual(affectedOn(found.pages[0], ONE, products.gate, recordOf(ONE, { version: '7.4.8' })), ['7.4.8', '10.0.2']);

  // Two pages for one CVE, whatever their number: neither is read. A rejected record: nothing is asked.
  const [page] = found.pages;
  for (const pages of [[page, { ...page, id: 'b' }], [page, { ...page, id: 'b' }, { ...page, id: 'c' }]]) {
    const twice = questionsOn({ ...found, pages }, products);
    assert.deepEqual([twice.questions.length, twice.aside.length, twice.aside[0].reason], [0, pages.length * 4, 'on_two_pages']);
  }
  const rejected = questionsOn({ ...found, records: new Map([[ONE, recordOf(ONE, { state: 'REJECTED' })], [TWO, recordOf(TWO)]]) }, products);
  assert.deepEqual([rejected.questions.length, rejected.aside.map(({ reason }) => reason)], [2, ['record_rejected', 'record_rejected']]);
});

const row = (version, subject, passage) => ({ version, subject, passage });
const GATE = [row('7.4.9', 'Cisco Secure Gate Release', '7.4 7.4.9')];
const PHONE = [row('15SU5', 'Cisco Phone Release', '15 15SU5')];
const answer = (releases) => ({ stop_reason: 'end_turn', content: [{ type: 'text', text: JSON.stringify({ reason: 'The table.', verdict: releases.length ? 'fixed' : 'unclear', releases }) }] });
/** One pass on the pages of `one`: a model that reads `gate` and `phone`, or what `say` answers. */
async function passOn(one, { say = (product) => answer(product.startsWith('Cisco Gate') ? GATE : PHONE), readings = [], published, over = {} } = {}) {
  const order = [];
  const reader = readerWith({ readings, refused: [], settings: { ...settings, ...over }, now: NOW, asked: async ({ messages }) => { const { cve, product } = JSON.parse(messages[0].content); order.push(`${product.split(',')[0]} ${cve}`); return say(product, cve); } });
  return { ...await readPages({ found: await one.read(), products, reader, published }), reader, order };
}

test('from the pages to the feed: checked entries, in the vendor\'s numbering or not', async () => {
  const { entries, questions, aside } = await passOn(world());
  const [gate, phone] = ['gate', 'phone'].map((key) => entries.find(({ product, cve }) => product === key && cve === ONE));
  assert.deepEqual(gate, { cve: ONE, product: 'gate', fixed: ['7.4.9'], status: 'confirmed', method: 'ai_reading', source_url: address('cisco-sa-gate-Ab1'), quote: `${ONE} […] Cisco Secure Gate Release […] 7.4 7.4.9`, uncertain_from: '7.5' });
  assert.deepEqual([phone.fixed, 'uncertain_from' in phone, phone.quote], [['15SU5'], false, `${ONE} […] Cisco Phone Release […] 15 15SU5`]);
  // The vendor holds no version of the phone as affected by the other one: nothing to compare 15SU5 with.
  assert.deepEqual(aside, [{ cve: TWO, product: 'phone', reason: 'unlisted', page: 'cisco-sa-gate-Ab1' }]);
  assert.deepEqual([verdict(gate, '7.4', '7.4.8'), verdict(gate, '7.4', '7.4.9'), verdict(gate, '7.6', '7.6.1'), verdict(phone, '15', '15SU4'), verdict(phone, '15', '15SU5'), verdict(phone, '15', '16SU1')], ['affected', 'fixed', 'to_confirm', 'affected', 'fixed', 'to_confirm']);

  const { fixes } = merge({ previous: null, entries, reasons: new Map(), products, withdrawn: [], now: NOW });
  const next = parse(serialize({ generated_at: NOW, fixes }));
  checkProducts(next.fixes, products, { settings, refused: [] });
  checkAgainstPages(next.fixes, questions);
  assert.throws(() => checkProducts(next.fixes, products, { settings: { ...settings, enabled: false }, refused: [] }), /is off/);
  assert.throws(() => checkProducts([{ ...gate, source_url: 'https://github.com/acme/server/releases/tag/v1' }], products, { settings, refused: [] }), /an advisory of Cisco/);
});

test('a character lost on the way: the text is the same as with it, and no version near one is published', async () => {
  const lose = (text) => text.replace(/[^\x00-\x7f]/g, (one) => '\ufffd'.repeat(Buffer.byteLength(one)));
  const gate = async (fixed, passage = '7.4 7.4.9', subject = GATE[0].subject) => {
    const [whole, damaged] = await Promise.all([fixed, lose(fixed)].map(async (text) => {
      const one = world({ documents: { 'cisco-sa-gate-Ab1': documentOf('cisco-sa-gate-Ab1', { fixed: text }) } });
      const { entries, aside, questions, reader } = await passOn(one, { say: (product) => answer(product.startsWith('Cisco Gate') ? [row('7.4.9', subject, passage), row('10.0.3', 'Cisco Secure Gate Release', '10.0 10.0.3')] : PHONE) });
      const found = { fixed: entries.find(({ cve, product }) => cve === ONE && product === 'gate')?.fixed, why: aside.find(({ cve, product }) => cve === ONE && product === 'gate')?.reason };
      return { ...found, sections: questions[0].page.sections, prints: reader.kept.map(({ fingerprint }) => fingerprint).sort() };
    }));
    // An answer paid on one of the two texts is good for the other.
    assert.deepEqual(damaged, whole);
    return whole.fixed ?? whole.why;
  };
  const table = FIXED.replace('10.0.3<sup>1</sup>', '10.0.3');
  assert.deepEqual(await gate(table), ['7.4.9', '10.0.3']);
  // Far from the versions: the sentences around the table, and the cell of another branch.
  assert.deepEqual(await gate(`The \u201cFirst Fixed\u201d release \u2014 see below.\n${table}`), ['7.4.9', '10.0.3']);
  assert.deepEqual(await gate(table.replace('7.4.9', '7.4.9    7.6  \u2014')), ['7.4.9', '10.0.3']);
  // In the cell of one of them: \u2264 says the contrary of a fix, \u2020 sends to a footnote, and a quotation mark looks the same once lost.
  for (const beside of ['\u22647.4.9', '\u2264 7.4.9', '7.4.9\u2020', '7.4.9 \u2020', '\u201c7.4.9\u201d', '\u201c7.4.9', '7.4.9\u201d', '\u2264 Release 7.4.9']) {
    const text = table.replace('7.4.9', beside);
    const [before] = beside.split('7.4.9');
    for (const passage of ['7.4.9', `7.4 ${beside.replace(/[^\x00-\x7f]/g, '\ufffd')}`, ...(before ? [] : ['7.4 7.4.9'])]) assert.deepEqual(await gate(text, passage), ['10.0.3'], `${beside} ${passage}`);
  }
  // In the words quoted, for the version or for the product.
  assert.deepEqual(await gate(`${table}\nThis release isn\u2019t affected: Secure Gate Release 7.4.9.`, 'isn\ufffdt affected: Secure Gate Release 7.4.9', 'Secure Gate Release'), ['10.0.3']);
  // Nothing else to publish: the CVE stays aside, with its reason.
  assert.deepEqual(await gate(table.replace('7.4.9', '7.4.9\u2020').replace('10.0.3', '10.0.3\u2020')), 'lost');
});

test('the last look: the quote, the versions, and no affected version that reads as fixed', async () => {
  const { entries: [gate], questions } = await passOn(world());
  const check = (over, asked = questions) => () => checkAgainstPages([{ ...gate, ...over }], asked);
  assert.doesNotThrow(check({}));
  assert.throws(check({ quote: `${ONE} […] 7.4 7.4.10` }), /not on the page/);
  assert.throws(check({ fixed: ['7.4.10'] }), /not in the quote/);
  assert.throws(check({ uncertain_from: '10.0' }), /newer branches/);
  assert.throws(check({ uncertain_from: undefined }), /newer branches/);
  assert.throws(check({ source_url: address('cisco-sa-other-1') }), /page was not read/);
  for (const version of ['7.4.9', '7.4.12', '7.4.9+3']) assert.throws(check({}, questions.map((each) => ({ ...each, affected: [version] }))), /would read as fixed/, version);
});

test('a page that changes: its entry is asked about first, and leaves with a reason until it is read again', async () => {
  const first = await passOn(world());
  const at = (entries, previous, now, reasons = new Map()) => {
    const { fixes, withdrawn } = merge({ previous, entries, reasons, products, withdrawn: [], now, whyLifted: (from, entry) => whyLifted(from, entry, undefined, undefined) });
    const next = parse(serialize({ generated_at: now, fixes }));
    if (previous) checkContinuity(previous, next, withdrawn);
    return { next, withdrawn };
  };
  const { next: before } = at(first.entries, null, NOW);
  // The same page: nothing is asked again.
  assert.deepEqual((await passOn(world(), { readings: first.reader.kept })).order, []);

  const later = '2026-12-31T00:00:00Z';
  const changed = world({ documents: { 'cisco-sa-gate-Ab1': documentOf('cisco-sa-gate-Ab1', { fixed: `${FIXED}\nMore words.` }) } });
  const published = new Set(['phone CVE-2026-1000']);
  const waiting = await passOn(changed, { readings: first.reader.kept, published, over: { per_pass: 1 } });
  assert.deepEqual(waiting.order, ['Cisco Phone CVE-2026-1000']);
  const { withdrawn } = at(waiting.entries, before, later);
  assert.deepEqual(withdrawn.map(({ cve, product, reason }) => [cve, product, reason]), [[ONE, 'gate', 'page_changed'], [TWO, 'gate', 'page_changed']]);

  // A later fix in another branch: the doubt starts later, with its reason.
  const more = world({ documents: { 'cisco-sa-gate-Ab1': documentOf('cisco-sa-gate-Ab1', { fixed: FIXED.replace('10.0.3<sup>1</sup>', '10.0.3') }) } });
  const say = (product) => answer(product.startsWith('Cisco Gate') ? [...GATE, row('10.0.3', 'Cisco Secure Gate Release', '10.0 10.0.3')] : PHONE);
  const { next } = at((await passOn(more, { say })).entries, before, later);
  assert.deepEqual(next.fixes.filter(({ product, cve }) => product === 'gate' && cve === ONE).map(({ fixed, uncertain_from: from }) => [fixed, from]), [[['7.4.9', '10.0.3'], '10.1']]);

  // Neither Cisco nor the model answers: what is published stays as it is.
  const kept = hold({ previous: before, failed: new Map([['gate', 'Cisco answered 403'], ['phone', 'Cisco answered 403']]), before: [], products, now: later });
  assert.deepEqual([kept.entries, kept.failing.map(({ doubts }) => doubts)], [before.fixes, [{}, {}]]);
});

test('taking the products out of products.json is enough: their entries leave at the next pass, and their words with them', async () => {
  const first = await passOn(world());
  const other = { cve: ONE, product: 'server', fixed: ['2.1.4'], status: 'confirmed', method: 'release_notes', source_url: 'https://github.com/acme/server/releases/tag/v2.1.4', quote: `Fix ${ONE}`, added_at: NOW };
  // More of them than a pass can lose by accident.
  const many = Array.from({ length: 60 }, (_, i) => ({ ...first.entries[0], cve: `CVE-2026-${20000 + i}`, quote: first.entries[0].quote.replace(ONE, `CVE-2026-${20000 + i}`), added_at: NOW }));
  const previous = parse(serialize({ generated_at: NOW, fixes: [other, ...many] }));
  const without = { server: { name: 'Server' } };
  const later = '2026-12-31T00:00:00Z';
  const { fixes, withdrawn } = merge({ previous, entries: [other], reasons: new Map(), products: without, withdrawn: [], now: later });
  const next = parse(serialize({ generated_at: later, fixes }));
  checkContinuity(previous, next, withdrawn);
  assert.throws(() => checkVolume(previous, next, false), /60 fixed versions removed/);
  checkVolume(stillRead(previous, without), next, false);
  assert.deepEqual([next.fixes.map(({ product }) => product), withdrawn.length, new Set(withdrawn.map(({ reason }) => reason))], [['server'], 60, new Set(['product_removed'])]);
  assert.doesNotMatch(JSON.stringify(withdrawn), /Secure Gate/);
  // Nothing is asked about them any more, so nothing of their pages is kept.
  const reader = readerWith({ readings: first.reader.kept, refused: [], settings, now: later, asked: async () => assert.fail('asked') });
  const found = await world().read();
  await readPages({ found: { ...found, pages: [] }, products: {}, reader });
  assert.deepEqual([first.reader.kept.length > 0, reader.kept], [true, []]);
});

test('with answers of a local model, the pages without any answer are asked about first, the second looks last', async () => {
  const local = { model: 'home-1', effort: 'medium', checked_one_in: 1 };
  const at = async (over, { readings = [], local: list = [], published } = {}) => {
    const order = [];
    const reader = readerWith({ readings, local: list, refused: [], settings: { ...settings, local, ...over }, now: NOW, asked: async ({ messages }) => { const { cve, product } = JSON.parse(messages[0].content); order.push(`${product.split(',')[0]} ${cve}`); return answer(product.startsWith('Cisco Gate') ? GATE : PHONE); } });
    return { ...await readPages({ found: await world().read(), products, reader, published }), reader, order };
  };
  // What a person's run of the local model gives: the same reader, with its settings and no limit.
  const { reader: { kept } } = await at({ ...local, local: undefined, per_pass: Infinity });
  assert.deepEqual([kept.length, kept[0].model, 'reason' in kept[0]], [4, 'home-1', false]);
  const some = kept.filter(({ cve, product }) => !(cve === TWO && product === 'gate') && !(cve === ONE && product === 'phone'));
  const { order, entries, reader } = await at({}, { local: some, published: new Set([`phone ${ONE}`]) });
  assert.deepEqual(order.slice(0, 2), [`Cisco Phone ${ONE}`, `Cisco Gate ${TWO}`]);
  assert.deepEqual([order.length, reader.both, reader.kept.length], [4, { local: 2, agreed: 2, alone: 0, apart: 0 }, 4]);
  const sorted = (list) => list.map((entry) => JSON.stringify(entry)).sort();
  assert.deepEqual(sorted(entries), sorted((await at({}, { local: kept })).entries));
  // The limit of the pass goes to the pages without an answer, and the local ones count without a second look.
  const short = await at({ per_pass: 1 }, { local: some });
  assert.deepEqual([short.order.length, short.reader.both.local, short.reader.both.agreed, short.aside.filter(({ reason }) => reason === 'not_read_yet').length], [1, 2, 0, 1]);
  assert.deepEqual((await at({ per_pass: 0 }, { local: kept })).entries.length, entries.length);
});

test('of an advisory, only the words that point at a version are kept: no reason, no paragraph', async () => {
  const paragraph = FIXED.slice(0, 260);
  assert.ok(paragraph.length > 200);
  const { entries, reader } = await passOn(world(), { say: (product) => answer(product.startsWith('Cisco Gate') ? [...GATE, row('10.0.3', 'Cisco Secure Gate Release', paragraph)] : PHONE) });
  assert.deepEqual(entries.map(({ product }) => product), ['phone']);
  assert.deepEqual(reader.kept.find(({ product }) => product === 'gate').releases, [...GATE, row('10.0.3', '', '')]);
  assert.ok(reader.kept.every((reading) => !('reason' in reading)));
  // An answer without a version keeps no word of the page.
  const silent = await passOn(world(), { say: () => ({ stop_reason: 'end_turn', content: [{ type: 'text', text: JSON.stringify({ reason: 'x', verdict: 'unclear', releases: GATE }) }] }) });
  assert.ok(silent.reader.kept.every(({ releases }) => releases.length === 0));
});

test('the products read this way are all described as they must be', () => {
  const [paged, others] = splitByPages(readProducts());
  // None at all is allowed: that is how this source is given up.
  assert.ok(Object.values(others).every((product) => product.stable_tag));
  // One page can name several of them: no name is that of two products, but in a list of both.
  const names = Object.entries(paged).flatMap(([key, { name, called }]) => [name, ...called].map((each) => [each, key]));
  const shared = names.filter(([name], i) => names.findIndex(([other]) => other === name) !== i).map(([name]) => name);
  assert.ok(shared.every((name) => name === 'Secure FTD Software Release and Secure FMC'), shared.join(', '));
  assert.equal(quotable(pageOf(documentOf('cisco-sa-gate-Ab1'), 'cisco-sa-gate-Ab1')).startsWith(`${ONE}\n${TWO}\n`), true);
});
