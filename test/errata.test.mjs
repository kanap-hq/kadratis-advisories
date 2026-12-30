import assert from 'node:assert/strict';
import test from 'node:test';
import { checkAgainstReleases, checkProducts } from '../src/checks.mjs';
import { entryFor, historyOf, mentionsOf, whyLifted } from '../src/entries.mjs';
import { advisoryPage, heldOpen, readErrata, releaseOf, standingOf } from '../src/errata.mjs';
import { parse, serialize } from '../src/feed.mjs';
import { readProducts } from '../src/products.mjs';

const { 'red-hat-openshift': openshift, 'redhat-satellite': satellite } = readProducts();
const CVE = 'CVE-2026-1000';
const LATER = '2026-12-28T00:00:00.000Z';
const images = (version) => `Red Hat Security Advisory: OpenShift Container Platform ${version} bug fix and security update`;
const packages = (version) => `Red Hat Security Advisory: OpenShift Container Platform ${version} packages and security update`;

const document = (id, title, { cves = [CVE], details = '', links = cves, status = { fixed: ['a'], known_not_affected: ['b'] }, at = '2026-12-14T09:00:00+00:00' } = {}) => ({
  document: {
    title,
    tracking: { id, initial_release_date: at },
    notes: [{ title: 'Topic', text: 'x' }, { title: 'Details', text: details }],
    references: [{ url: advisoryPage(id) }, ...links.map((cve) => ({ url: `https://access.redhat.com/security/cve/${cve}` }))],
  },
  vulnerabilities: cves.map((cve) => ({ cve, product_status: status })),
});

/** What Red Hat serves: the list, one page per CVE, one document per advisory. */
const site = (advisories, { states = [], name = 'Red Hat OpenShift Container Platform 4.21', pages = {} } = {}) => async (url) => {
  if (url.includes('/csaf.json?')) return Object.keys(advisories).map((RHSA) => ({ RHSA, CVEs: [CVE], released_on: '2026-12-14T09:00:00Z' }));
  const cve = /\/cve\/(.*)\.json$/.exec(url)?.[1];
  if (cve) return pages[cve] ?? { name: cve, affected_release: Object.keys(advisories).map((advisory) => ({ product_name: name, advisory })), package_state: states };
  const [, year, number] = /rhsa-(\d+)_(\d+)\.json$/.exec(url);
  return advisories[`RHSA-${year}:${number}`];
};

const built = { vendor: 'Red Hat', product: 'Red Hat OpenShift Container Platform 4.21', defaultStatus: 'affected', versions: [{ version: '1797039476', lessThan: '*', status: 'unaffected' }], cpes: ['cpe:/a:redhat:openshift:4.21::el9', 'cpe:/a:redhat:satellite:6.19::el9'] };
const record = (affected = [built], text = 'A flaw was found.', cve = CVE) => ({ cveMetadata: { cveId: cve, state: 'PUBLISHED' }, containers: { cna: { affected, descriptions: [{ value: text }], providerMetadata: { dateUpdated: LATER } } } });

async function run(product, key, fetchJson, cveRecord = record()) {
  const data = await readErrata(product, fetchJson, async () => cveRecord);
  if (data.aside.has(CVE)) return { data, reason: data.aside.get(CVE) };
  const history = historyOf(product, data.releases, data.tags);
  return { data, history, ...entryFor({ cve: CVE, productKey: key, product, mentions: mentionsOf(history).get(CVE), history, record: cveRecord }) };
}

test('one version per branch, its images and its packages, and no newer branch taken as fixed', async () => {
  const { entry, data, history } = await run(openshift, 'red-hat-openshift', site({
    'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')),
    'RHSA-2026:1002': document('RHSA-2026:1002', packages('4.21.46'), { links: [], details: `Security Fix(es):\n\n* kubectl: Arbitrary file write\n(${CVE})\n\nFor more details, see:` }),
    'RHSA-2026:1003': document('RHSA-2026:1003', images('4.22.26'), { at: '2026-12-15T09:00:00+00:00' }),
  }));
  assert.deepEqual(entry.fixed, ['4.21.46', '4.22.26']);
  assert.equal(entry.uncertain_from, '4.23');
  assert.equal(entry.method, 'security_advisory');
  assert.equal(entry.source_url, 'https://access.redhat.com/errata/RHSA-2026:1001');
  assert.equal(entry.quote, `Red Hat Security Advisory: OpenShift Container Platform 4.21.46 […] https://access.redhat.com/security/cve/${CVE}`);

  const { fixes } = parse(serialize({ generated_at: '2026-12-29T00:00:00Z', fixes: [{ ...entry, added_at: '2026-12-29T00:00:00Z' }] }));
  const sources = new Map([['red-hat-openshift', { product: openshift, ...data }]]);
  checkAgainstReleases(fixes, sources);
  checkProducts(fixes, { 'red-hat-openshift': openshift });
  assert.throws(() => checkAgainstReleases([{ ...fixes[0], uncertain_from: undefined }], sources));
  assert.throws(() => checkAgainstReleases([{ ...fixes[0], uncertain_from: '5.0' }], sources));
  assert.throws(() => checkProducts([{ ...fixes[0], source_url: 'https://access.redhat.com/errata/RHBA-2026:1001' }], { 'red-hat-openshift': openshift }), /an advisory of Red Hat/);
  // When the fix reaches the next branch, the doubt moves up with it.
  assert.equal(whyLifted('4.23', { fixed: ['4.22.26', '5.0.4'] }, [], history), 'settled_by_notes');
});

test('a component that stays open, whatever the word, leaves the CVE out', async () => {
  const advisories = { 'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')) };
  const states = (fix_state, product_name = 'Red Hat OpenShift Container Platform 4') => [{ product_name, fix_state }];
  for (const state of ['Affected', 'Fix deferred', 'Will not fix', 'Under investigation', 'Something new']) {
    assert.equal((await run(openshift, 'red-hat-openshift', site(advisories, { states: states(state) }))).reason, 'component_still_affected');
  }
  assert.ok((await run(openshift, 'red-hat-openshift', site(advisories, { states: states('Not affected') }))).entry);
  assert.ok((await run(openshift, 'red-hat-openshift', site(advisories, { states: states('Affected', 'Red Hat Enterprise Linux 9') }))).entry);
});

test('the CVE record is a second opinion, unless it is older than the last advisory', async () => {
  const open = { ...built, versions: undefined };
  const advisories = { 'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')) };
  assert.equal((await run(openshift, 'red-hat-openshift', site(advisories), record([built, open]))).reason, 'component_still_affected');
  // The list can carry a later date than the advisory: the record is weighed again, against the advisory itself.
  const listedLater = async (url) => (url.includes('/csaf.json?') ? [{ CVEs: [CVE], released_on: '2026-12-29T00:00:00Z' }] : site(advisories)(url));
  assert.equal((await run(openshift, 'red-hat-openshift', listedLater, record([built, open]))).reason, 'component_still_affected');
  assert.ok(!heldOpen([{ ...open, updatedAt: '2026-12-11T00:00:00Z' }], '2026-12-14T09:00:00+00:00'));
  assert.ok(!heldOpen([{ ...open, defaultStatus: 'unaffected', updatedAt: LATER }], '2026-12-14T09:00:00+00:00'));
  assert.equal((await run(openshift, 'red-hat-openshift', site(advisories), record([{ vendor: 'golang', product: 'net/http' }]))).reason, 'record_names_another_product');
  assert.equal((await run(openshift, 'red-hat-openshift', site(advisories), null)).reason, 'record_not_published');
});

test('Red Hat is not asked about a CVE the record already sets aside', async () => {
  const fetchJson = site({ 'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')) });
  const asked = [];
  await readErrata(openshift, (url) => { asked.push(url); return fetchJson(url); }, async () => record([{ vendor: 'golang', product: 'net/http' }]));
  assert.equal(asked.filter((url) => !url.includes('/csaf.json?')).length, 0);
});

test('a fix that a later CVE calls incomplete is left out', async () => {
  const fetchJson = site({ 'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')) });
  const list = async (url) => (url.includes('/csaf.json?') ? [{ CVEs: [CVE, 'CVE-2026-2000'], released_on: '2026-12-14T09:00:00Z' }] : fetchJson(url));
  const { aside } = await readErrata(openshift, list, async (cve) => (cve === CVE ? record() : record([built], `This is an incomplete fix of ${CVE.toLowerCase()}.`, cve)));
  assert.equal(aside.get(CVE), 'earlier_fix');
});

test('every advisory of the CVE must name a version, and one per branch', async () => {
  const good = { 'RHSA-2026:1001': document('RHSA-2026:1001', images('4.21.46')) };
  const with2 = (title, options) => site({ ...good, 'RHSA-2026:1002': document('RHSA-2026:1002', title, options) });
  assert.equal((await run(openshift, 'red-hat-openshift', with2('Red Hat Security Advisory: NFD Operator hardening update for Red Hat OpenShift Container Platform'))).reason, 'advisory_without_version');
  assert.equal((await run(openshift, 'red-hat-openshift', with2('Red Hat Security Advisory: OpenShift Container Platform 4.21 O-Cloud Manager extras update'))).reason, 'advisory_without_version');
  assert.equal((await run(openshift, 'red-hat-openshift', with2(`${images('4.21.47')} (technology preview)`))).reason, 'advisory_without_version');
  assert.equal((await run(openshift, 'red-hat-openshift', with2(images('4.21.47')))).reason, 'named_twice_in_a_branch');
  assert.equal(standingOf({ name: CVE, affected_release: [{ product_name: 'Red Hat OpenShift Container Platform 4.21', advisory: 'RHBA-2026:1' }] }, CVE, openshift).reason, 'advisory_without_version');
  assert.equal(standingOf({ name: 'CVE-2026-9999' }, CVE, openshift).reason, 'advisory_of_another_product');
  assert.throws(() => releaseOf(document('RHSA-2026:1', images('4.21.46')), 'RHSA-2026:2', openshift), /another advisory/);
  assert.throws(() => releaseOf(null, 'RHSA-2026:2', openshift), /none/);
});

test('the advisory must hold the CVE as fixed, and name it in its list of fixes or its links', async () => {
  const title = 'Red Hat Security Advisory: Satellite 6.19.7 Async Update';
  const name = 'Red Hat Satellite 6.19 for RHEL 9';
  const one = (options) => run(satellite, 'redhat-satellite', site({ 'RHSA-2026:1001': document('RHSA-2026:1001', title, { links: [], ...options }) }, { name }));
  const item = (text) => ({ details: `Red Hat Satellite is a system management solution.\n\nSecurity Fix(es):\n\n${text}\n\nBug Fix(es):\n\n* a page` });
  assert.equal((await one(item(`* safemode: Jail allow-list bypass via\nop-assign expressions (${CVE}).`))).entry.quote, `Red Hat Security Advisory: Satellite 6.19.7 […] * safemode: Jail allow-list bypass via op-assign expressions (${CVE}).`);
  assert.ok((await one(item(`* pyjwt: Token forgery (CVE-2026-2000, ${CVE})`))).entry);
  assert.equal((await one({})).reason, 'no_fix_wording');
  assert.equal((await one(item(`* safemode: see ${CVE} for the details`))).reason, 'no_fix_wording');
  assert.equal((await one({ details: `Known issue(s):\n\n* safemode: Jail bypass (${CVE})` })).reason, 'no_fix_wording');
  assert.equal((await one(item(`* foreman: secrets disclosed (incomplete CVE-2026-2000 fix) (${CVE})`))).reason, 'partial');
  assert.equal((await one({ ...item(`* safemode: Jail bypass (${CVE})`), status: { fixed: ['a'], known_affected: ['b'] } })).reason, 'no_fix_wording');
  assert.equal((await one({ ...item(`* safemode: Jail bypass (${CVE})`), status: { known_affected: ['b'] } })).reason, 'no_fix_wording');
});

test('an empty list stops the pass: an outage is not a quiet day', async () => {
  await assert.rejects(readErrata(openshift, async () => [], async () => null), /lists no advisory/);
  await assert.rejects(readErrata(openshift, async () => null, async () => null), /lists no advisory/);
});
