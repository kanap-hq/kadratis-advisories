// Reads Cisco's security advisories. The NVD says which ones exist, and Cisco publishes each of them as a CSAF file,
// made to be read by programs. One page speaks of several products and of several CVEs, in free text and in tables:
// a model reads it (`reading.mjs`), and `evidence.mjs` checks its answer against the versions Cisco holds as affected.
// Everything read here is data: never print it, never run it.

import { setTimeout as wait } from 'node:timers/promises';
import { blocksOf, nameKey, readRecord } from './cve.mjs';
import { LOST } from './evidence.mjs';
import { CVE_ID } from './feed.mjs';
import { each, withRetries } from './github.mjs';

const LIST = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
/** Where Cisco's own API sends for these files (`csafUrl`). They are on www.cisco.com too, that refuses GitHub's machines. */
const DOCUMENTS = 'https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory';
const NAME_GIVEN = { 'user-agent': 'kadratis-advisories' };
const ADVISORY = /^https:\/\/sec\.cloudapps\.cisco\.com\/security\/center\/content\/CiscoSecurityAdvisory\/(cisco-sa-[A-Za-z0-9_-]+)$/;
/** The first day read. An older advisory is not: its CVE stays without an entry. */
export const SINCE = '2026-07-01';
/** The NVD accepts 120 days at most, and five requests in 30 seconds. */
const WINDOW = 100 * 24 * 60 * 60 * 1000;
const PAUSE = 7000;
/** What says nothing of the versions. Left out, a change there does not ask the question again. */
const ASIDE = new Set(['Vulnerability Policy', 'Exploitation and Public Announcements', 'Source', 'Legal Disclaimer', 'Indicators of Compromise']);

/** The JSON at `url`, or null when there is no such page. */
async function readJson(url) {
  return withRetries(async () => {
    const [who, headers] = url.startsWith(DOCUMENTS) ? ['Cisco', NAME_GIVEN] : ['The NVD', {}];
    const response = await fetch(url, { headers, signal: AbortSignal.timeout(60_000) });
    if (response.status === 404) return null;
    // A refusal is not an outage: asking again at once would only make it last.
    if (!response.ok) throw Object.assign(new Error(`${who} answered ${response.status}`), { final: response.status === 403 });
    return response.json();
  }, { delay: 6000 });
}

/** CVE → the advisories of Cisco that the NVD links it to. */
async function readList(now, fetchJson, pause) {
  const advisories = new Map();
  for (let from = Date.parse(SINCE); from < now; from += WINDOW) {
    if (from > Date.parse(SINCE)) await wait(pause);
    const day = (at) => new Date(at).toISOString().slice(0, 23);
    const list = await fetchJson(`${LIST}?keywordSearch=Cisco&pubStartDate=${day(from)}&pubEndDate=${day(Math.min(from + WINDOW, now) - 1)}`);
    // One page holds 2,000 CVEs, ten times what Cisco publishes in this time.
    if (!Array.isArray(list?.vulnerabilities) || list.vulnerabilities.length !== list.totalResults) throw new Error('The NVD did not give its whole list');
    for (const { cve: { id: cve, references } } of list.vulnerabilities) {
      const ids = (references ?? []).map(({ url }) => ADVISORY.exec(url)?.[1]).filter(Boolean);
      if (CVE_ID.test(cve) && ids.length > 0) advisories.set(cve, new Set(ids));
    }
  }
  if (advisories.size === 0) throw new Error('The NVD lists no advisory of Cisco');
  return advisories;
}

/**
 * The advisories that speak of one of `products`: `{ pages, records }`, the newest first. `records`: the CVE records
 * of their CVEs. Cisco is asked only for the advisories whose CVE record names a product read here.
 */
export async function readCisco(products, now, { fetchJson = readJson, recordOf = readRecord, pause = PAUSE } = {}) {
  const listed = await readList(now, fetchJson, pause);
  const records = new Map();
  await each(listed.keys(), 12, async (cve) => records.set(cve, await recordOf(cve)));
  const wanted = new Set();
  for (const [cve, ids] of listed) {
    const record = records.get(cve);
    if (record?.containers && Object.values(products).some((product) => blocksOf(record, product).length > 0)) for (const id of ids) wanted.add(id);
  }
  const pages = [];
  await each(wanted, 3, async (id) => {
    const document = await fetchJson(`${DOCUMENTS}/${id}/csaf/${id}.json`);
    if (document) pages.push(pageOf(document, id));
  });
  // One address that leads nowhere is a mistake in a CVE record. Many are an outage.
  const missing = wanted.size - pages.length;
  if (missing > Math.max(3, wanted.size / 10)) throw new Error(`Cisco has no page for ${missing} of its ${wanted.size} advisories`);
  await each(new Set(pages.flatMap(({ cves }) => cves).filter((cve) => !records.has(cve))), 12, async (cve) => records.set(cve, await recordOf(cve)));
  pages.sort((a, b) => (`${b.publishedAt} ${b.id}` < `${a.publishedAt} ${a.id}` ? -1 : 1));
  return { pages, records };
}

/**
 * Text as the page shows it: without the addresses of its links, and with the mark of a footnote set apart, `[1]`.
 * This address loses the characters outside ASCII, and gives U+FFFD two or three times for each. All of them become
 * `LOST`, whether they were lost or not: the text, and what was read of it, stay the same the day Cisco mends its files.
 */
const shown = (text) => String(text ?? '').replace(/[^\x00-\x7f]+/g, LOST).replace(/ ?\["[^"\]]*"\]/g, '').replace(/\(?<sup>\s*(.*?)\s*<\/sup>\)?(\S?)/g, (_, mark, next) => ` [${mark}]${next && ` ${next}`}`);

/**
 * One advisory: `{ id, url, title, publishedAt, cves, sections, held }`. `sections`: its parts that can speak of
 * versions, each with its title. `held`: CVE → `[{ family, version }]`, what Cisco's data hold as affected by it.
 */
export function pageOf(document, id) {
  const { title, tracking, references, notes } = document?.document ?? {};
  const url = (references ?? []).find(({ category, url: address }) => category === 'self' && ADVISORY.exec(address)?.[1] === id)?.url;
  if (tracking?.id !== id || !url || Number.isNaN(Date.parse(tracking.initial_release_date))) throw new Error(`${id}: Cisco answered with another advisory, or none`);
  const versions = new Map();
  const walk = (branches, family) => {
    for (const { category, name, product, branches: below } of branches ?? []) {
      const own = category === 'product_family' ? name : family;
      if (product) versions.set(product.product_id, { family: own, version: product.name });
      walk(below, own);
    }
  };
  walk(document.product_tree?.branches, null);
  // A version on a given device: what counts here is the version.
  for (const { full_product_name: whole, product_reference: part } of document.product_tree?.relationships ?? []) if (versions.has(part)) versions.set(whole.product_id, versions.get(part));
  const found = (document.vulnerabilities ?? []).filter(({ cve }) => CVE_ID.test(cve));
  return {
    id, url, title: shown(title), publishedAt: tracking.initial_release_date, cves: found.map(({ cve }) => cve),
    sections: (notes ?? []).filter((note) => note.category !== 'legal_disclaimer' && !ASIDE.has(note.title)).map((note) => `${note.title ?? ''}\n${shown(note.text)}`),
    held: new Map(found.map(({ cve, product_status: status }) => [cve, (status?.known_affected ?? []).map((one) => versions.get(one)).filter(Boolean)])),
    families: [...new Set([...versions.values()].map(({ family }) => family).filter(Boolean))],
  };
}

/** The versions of `product` that the vendor holds as affected by `cve`: on the page, and in the CVE record. Each can forget some. */
export function affectedOn(page, cve, product, record) {
  const names = new Set(product.cve_names.map(([, name]) => nameKey(name)));
  const recorded = blocksOf(record, product).flatMap(({ versions }) => versions ?? []).filter(({ status }) => status === 'affected');
  return [...new Set([
    ...(page.held.get(cve) ?? []).filter(({ family }) => names.has(nameKey(family))).map(({ version }) => version),
    ...recorded.flatMap(({ version, lessThanOrEqual }) => [version, lessThanOrEqual]),
  ].filter(Boolean))];
}

const NAME = /^[\p{L}\p{N} ().&/-]{2,120}$/u;

/** What is wrong with the description of a product of Cisco in `products.json`, or null. */
export function ciscoProblem({ advisories, called }) {
  if (advisories !== 'cisco') return 'the vendor of the advisories is not one the robot reads';
  return Array.isArray(called) && called.every((name) => NAME.test(name)) ? null : 'the names used on the pages are not valid';
}

export const isCiscoPage = (url) => ADVISORY.test(url);
