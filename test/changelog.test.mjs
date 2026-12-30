import assert from 'node:assert/strict';
import test from 'node:test';
import { readChangelogs, readCveTable, sectionPage, sectionsOf } from '../src/changelog.mjs';
import { checkAgainstReleases, checkProducts } from '../src/checks.mjs';
import { entryFor, historyOf, mentionsOf } from '../src/entries.mjs';
import { parse, serialize } from '../src/feed.mjs';
import { readProducts } from '../src/products.mjs';
import { ELISION, quotes } from '../src/quotes.mjs';

const corretto = readProducts()['amazon-corretto'];
const CVE = 'CVE-2026-1000';
const table = (version, rows) => `The following CVEs are addressed in ${version}:\n\n| CVE | CVSS | Component |\n|-----|------|-----------|\n${rows.map((cve) => `| ${cve} | 7.0 | client-libs/2d |`).join('\n')}\n`;
const section = (version, date, cves = [], title = `## Corretto version: ${version}`) => `${title}\nRelease Date: ${date}\n\n**Target Platforms**\n\n+ macOS\n\n| Issue Name | Platform |\n|---|---|\n| JDK-1 | All |\n\n${cves.length ? table(version, cves) : ''}\n`;
const changelog = (...sections) => `# Change Log\n\nThe following sections describe the changes.\n\n${sections.join('')}`;

test('a row of the table is a fix, with both passages quoted as written', () => {
  const notes = section('21.0.13.0.10', 'October 20, 2026', [CVE, 'CVE-2026-1001']);
  const mentions = readCveTable(notes, '21.0.13.0.10');
  assert.deepEqual(mentions.map(({ cve, doubt }) => [cve, doubt]), [[CVE, null], ['CVE-2026-1001', null]]);
  assert.equal(mentions[0].quote, `The following CVEs are addressed in 21.0.13.0.10:${ELISION}| ${CVE} | 7.0 | client-libs/2d |`);
  assert.ok(quotes(notes, mentions[0].quote));
  // Two passages in the other order, or one that is not there, are not a quote.
  assert.ok(!quotes(notes, mentions[0].quote.split(ELISION).reverse().join(ELISION)));
  assert.ok(!quotes(notes, `${mentions[0].quote}${ELISION}`));
  assert.ok(!quotes(notes, mentions[0].quote.replace('7.0', '8.0')));
});

test('anything but the table of this very version leaves a doubt', () => {
  const doubt = (notes) => readCveTable(notes, '21.0.13.0.10').find(({ cve }) => cve === CVE)?.doubt;
  assert.equal(doubt(table('21.0.13.0.10', [CVE])), null);
  // The table of a release whose title was lost: it says so itself.
  assert.equal(doubt(table('21.0.12.8.1', [CVE])), 'fixed_elsewhere');
  assert.equal(doubt(`| Update zlib | All | ${CVE}: Corretto is not affected | |`), 'outside_the_table');
  assert.equal(doubt(`${table('21.0.13.0.10', ['CVE-2026-1001'])}\n| ${CVE} | 7.0 | client-libs/2d |`), 'outside_the_table');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace('| CVE | CVSS | Component |', '| CVE | CVSS | Still affected |')), 'outside_the_table');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace('addressed in', 'not addressed in')), 'outside_the_table');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace(':\n', ':\n\nExcept on Windows, where they are not.\n')), 'outside_the_table');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace('client-libs/2d', 'client-libs/2d, not fixed yet')), 'not_fixed');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace('client-libs/2d', 'client-libs/2d <b>')), 'outside_the_table');
  assert.equal(doubt(table('21.0.13.0.10', [CVE]).replace('client-libs', 'client\u200b-libs')), 'outside_the_table');
  assert.equal(doubt(`<!--\n${table('21.0.13.0.10', [CVE])}\n-->`), undefined);
  // The same CVE for two components: one clear row does not hide the other.
  assert.equal(doubt(table('21.0.13.0.10', [CVE, CVE])), null);
  assert.equal(doubt(`${table('21.0.13.0.10', [CVE])}\n${CVE} is only fixed on Linux.`), 'outside_the_table');
});

test('the sections of a changelog, with the titles and the dates Amazon has written', () => {
  const releases = sectionsOf(changelog(
    section('11.0.33.0.9', 'October 20, 2026', [CVE]),
    section('11.0.32.9.1', 'July 21, 2026', [], '# Corretto version: 11.0.32.9.1'),
    section('11.0.16.8.1', '07-19-2022'),
    section('11.0.8.10.1', 'July 14, 2020', [], '## July 2020 critical patch update: Corretto version 11.0.8.10.1'),
    section('11.0.6.10.1', 'x', [], '## Corretto version: 11.0.6.10.1-1 (macOS and Windows)'),
    section('11.0.6.10.1', 'Jan 15, 2020', [], '## January 2020 critical patch update: Corretto version 11.0.6.10.1'),
  ), corretto, '11');
  assert.deepEqual(releases.map(({ tag, publishedAt }) => [tag, publishedAt.slice(0, 10)]), [['11.0.33.0.9', '2026-10-20'], ['11.0.32.9.1', '2026-07-21'], ['11.0.16.8.1', '2022-07-19'], ['11.0.8.10.1', '2020-07-14'], ['11.0.6.10.1', '2020-01-15']]);
  assert.equal(releases[0].url, 'https://github.com/corretto/corretto-11/blob/develop/CHANGELOG.md#corretto-version-1103309');
  // The release under it does not take the CVEs of a section, nor give it its own.
  assert.ok(!releases[1].notes.includes(CVE));
});

test('a section without a date lies between its neighbours', () => {
  const undated = section('17.0.3.6.1', 'x', [CVE]).replace(/Release Date.*\n/, '');
  const [, release] = sectionsOf(changelog(section('17.0.4.8.1', 'July 19, 2022'), undated, section('17.0.2.8.1', 'January 18, 2022')), corretto, '17');
  assert.deepEqual([release.taggedAt.slice(0, 10), release.publishedAt.slice(0, 10)], ['2022-01-18', '2022-07-19']);
  assert.throws(() => sectionsOf(changelog(undated), corretto, '17'), /newest section is not written as expected/);
});

test('a changelog that changes its form stops the pass', () => {
  const read = (...sections) => sectionsOf(changelog(...sections), corretto, '21');
  const old = section('21.0.12.8.1', 'July 21, 2026');
  assert.throws(() => read(section('21.0.13.0.10', 'October 20, 2026', [], '## Release 21.0.13.0.10 of Corretto'), old), /newest section/);
  assert.throws(() => read(section('21.0.13.0.10', 'February 31, 2026'), old), /newest section/);
  assert.throws(() => read(old, section('21.0.13.0.10', 'October 20, 2026')), /out of order/);
  assert.throws(() => read(section('21.0.13.0.10', 'October 20, 2026'), section('21.0.12.8.1', 'October 21, 2026')), /out of order/);
  assert.throws(() => read(section('21.0.12.8.1', 'October 20, 2026'), section('21.0.13.0.10', 'July 21, 2026')), /out of order/);
  assert.throws(() => read(section('17.0.21.0.10', 'October 20, 2026')), /another branch/);
  assert.throws(() => read(section('21.0.13.0.10', 'October 20, 2026'), section('21.0.12.8.1', 'July 21, 2026', [CVE], '## Corretto for macOS')), /title that cannot be read/);
});

const product = { ...corretto, branches: ['21', '17', '8'] };
const pages = (texts) => async (url) => texts[/corretto-(\d+)\//.exec(url)[1]] ?? null;
const record = (affected = [{ vendor: 'Oracle Corporation', product: 'Oracle Java SE', versions: [{ version: '21.0.12.1', status: 'affected' }, { version: '8u503', status: 'affected' }] }]) => ({ cveMetadata: { cveId: CVE, state: 'PUBLISHED' }, containers: { cna: { affected } } });

async function run(texts, cveRecord = record()) {
  const data = await readChangelogs(product, pages(texts));
  const history = historyOf(product, data.releases, data.tags);
  return { data, ...entryFor({ cve: CVE, productKey: 'amazon-corretto', product, mentions: mentionsOf(history).get(CVE), history, record: cveRecord }) };
}

const october = (branch, version, before, cves = [CVE]) => ({ [branch]: changelog(section(version, 'October 20, 2026', cves), section(before, 'July 21, 2026')) });

test('one entry across the changelogs, that the last checks accept', async () => {
  const texts = { ...october('21', '21.0.13.0.10', '21.0.12.8.1'), ...october('17', '17.0.21.0.10', '17.0.20.8.1'), ...october('8', '8.512.08.1', '8.502.07.1') };
  const { entry, data } = await run(texts);
  assert.deepEqual(entry.fixed, ['8.512.08.1', '17.0.21.0.10', '21.0.13.0.10']);
  assert.equal(entry.source_url, sectionPage(product, '21.0.13.0.10'));
  assert.equal(entry.uncertain_from, undefined);
  const { fixes } = parse(serialize({ generated_at: '2026-12-29T00:00:00Z', fixes: [{ ...entry, added_at: '2026-12-29T00:00:00Z' }] }));
  checkAgainstReleases(fixes, new Map([['amazon-corretto', { product, ...data }]]));
  checkProducts(fixes, { 'amazon-corretto': product });
  assert.throws(() => checkProducts([{ ...fixes[0], source_url: sectionPage(product, '21.0.12.8.1') }], { 'amazon-corretto': product }), /section of a fixed version/);
  assert.throws(() => checkAgainstReleases([{ ...fixes[0], quote: fixes[0].quote.replace('21.0.13.0.10', '21.0.12.8.1') }], new Map([['amazon-corretto', { product, ...data }]])), /quote is not in the notes/);
});

test('releases of one line hand the fix down: the next one, four weeks later, does not hold the entry back', async () => {
  const texts = { ...october('17', '17.0.21.0.10', '17.0.20.8.1', []), ...october('8', '8.512.08.1', '8.502.07.1', []) };
  const { entry } = await run({ ...texts, 21: changelog(section('21.0.13.1.2', 'November 17, 2026'), section('21.0.13.0.10', 'October 20, 2026', [CVE])) });
  assert.deepEqual(entry.fixed, ['21.0.13.0.10']);
  const { reason } = await run({ ...texts, 21: changelog(section('21.0.13.1.2', 'November 17, 2026', [CVE]), section('21.0.13.0.10', 'October 20, 2026', [CVE])) });
  assert.equal(reason, 'named_twice_in_a_branch');
});

test('a newer branch silent on the CVE is uncertain, even one products.json does not list yet', async () => {
  const texts = { ...october('21', '21.0.13.0.10', '21.0.12.8.1', []), ...october('17', '17.0.21.0.10', '17.0.20.8.1'), ...october('8', '8.512.08.1', '8.502.07.1') };
  assert.equal((await run(texts)).entry.uncertain_from, '21');
  const fixed21 = { ...texts, ...october('21', '21.0.13.0.10', '21.0.12.8.1') };
  assert.equal((await run({ ...fixed21, 22: changelog(section('22.0.0.36.1', 'September 1, 2026')) })).entry.uncertain_from, '22');
  // A repository opened in advance, without a release.
  assert.equal((await run({ ...fixed21, 22: '# Change Log\n' })).entry.uncertain_from, undefined);
});

test('a listed changelog that is gone stops the pass, and the CVE of a library stays with the library', async () => {
  const texts = { ...october('21', '21.0.13.0.10', '21.0.12.8.1'), ...october('17', '17.0.21.0.10', '17.0.20.8.1'), ...october('8', '8.512.08.1', '8.502.07.1') };
  await assert.rejects(run({ ...texts, 17: undefined }), /corretto-17: no changelog/);
  await assert.rejects(run({ ...texts, 17: '# Change Log\n' }), /corretto-17: no release read/);
  assert.equal((await run(texts, record([{ vendor: 'littlecms', product: 'little cms color engine', versions: [] }]))).reason, 'record_names_another_product');
});
