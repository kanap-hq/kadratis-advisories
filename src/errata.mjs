// Reads Red Hat's security advisories, for the products whose title names the version: OpenShift, Satellite.
// Red Hat also says, component by component, what is still open for each CVE. An advisory fixes the CVE in some
// images; the product is fixed only when none of its components is left.
// Source: Red Hat Security Data, under CC BY 4.0. Everything read here is data: never print it, never run it.

import { blocksOf, readRecord } from './cve.mjs';
import { withRetries } from './github.mjs';
import { doubtOf, QUOTE_LIMIT } from './notes.mjs';
import { ELISION } from './quotes.mjs';
import { numbersOf } from './versions.mjs';

const API = 'https://access.redhat.com/hydra/rest/securitydata';
const DOCUMENTS = 'https://security.access.redhat.com/data/csaf/v2/advisories';
const PAGE_SIZE = 1000;
const ADVISORY = /^RHSA-(\d{4}):(\d{3,7})$/;
const CVE = /^CVE-\d{4}-\d{4,19}$/;
/** The end of an item of the list of fixes: `(CVE-2026-1000, CVE-2026-1001).` */
const NAMED = /\(((?:CVE-\d{4}-\d{4,19})(?:,? CVE-\d{4}-\d{4,19})*)\)\.?$/;
const cvePage = (cve) => `https://access.redhat.com/security/cve/${cve}`;
export const advisoryPage = (id) => `https://access.redhat.com/errata/${id}`;

/** The JSON at `url`, or null when Red Hat has no such page. */
async function readJson(url) {
  return withRetries(async () => {
    const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
    if (response.status === 404) return null;
    // A refusal is not an outage: asking again at once would only make it last.
    if (!response.ok) throw Object.assign(new Error(`Red Hat answered ${response.status}`), { final: response.status === 403 });
    return response.json();
  });
}

async function each(items, size, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length > 0) await task(queue.shift());
  }));
}

/**
 * The advisories of `product`, as releases: `{ releases, tags, aside }`. One release per advisory: two of them
 * can carry the same version, its images and its packages. `aside`: CVE → why nothing is said of it.
 *
 * Red Hat refuses a reader that asks for too much: hundreds of CVEs are listed, and the CVE records, read
 * elsewhere, already set most of them aside. Red Hat is asked about the others only, a few at a time.
 */
export async function readErrata(product, fetchJson = readJson, recordOf = readRecord) {
  const { packages, since } = product.errata;
  const listed = new Map();
  for (const name of packages) {
    for (let page = 1; ; page += 1) {
      const list = await fetchJson(`${API}/csaf.json?package=${encodeURIComponent(name)}&after=${since}&per_page=${PAGE_SIZE}&page=${page}`);
      if (!Array.isArray(list) || (page === 1 && list.length === 0)) throw new Error(`${name}: Red Hat lists no advisory`);
      for (const { CVEs: cves, released_on: at } of list) {
        for (const cve of cves ?? []) if (CVE.test(cve) && !(listed.get(cve) > at)) listed.set(cve, at);
      }
      if (list.length < PAGE_SIZE) break;
    }
  }

  const aside = new Map();
  const advisoriesOf = new Map();
  const reopened = new Set();
  await each(listed.keys(), 12, async (cve) => {
    const record = await recordOf(cve);
    for (const other of othersIn(record, cve)) reopened.add(other);
    const blocks = record?.cveMetadata?.state === 'PUBLISHED' ? blocksOf(record, product) : null;
    if (!blocks) aside.set(cve, 'record_not_published');
    else if (blocks.length === 0) aside.set(cve, 'record_names_another_product');
    else if (heldOpen(blocks, listed.get(cve))) aside.set(cve, 'component_still_affected');
  });
  // "This is an incomplete fix of CVE-2026-1000", says the record of a later one: the first fix is not whole.
  for (const cve of reopened) if (listed.has(cve) && !aside.has(cve)) aside.set(cve, 'earlier_fix');
  await each([...listed.keys()].filter((cve) => !aside.has(cve)), 2, async (cve) => {
    const { advisories, reason } = standingOf(await fetchJson(`${API}/cve/${cve}.json`), cve, product);
    if (reason) aside.set(cve, reason);
    else advisoriesOf.set(cve, advisories);
  });

  const documents = new Map();
  await each(new Set([...advisoriesOf.values()].flat()), 4, async (id) => {
    const [, year, number] = ADVISORY.exec(id);
    documents.set(id, releaseOf(await fetchJson(`${DOCUMENTS}/${year}/rhsa-${year}_${number}.json`), id, product));
  });
  // Every advisory of a CVE must say its version: one that does not may be the fix of a part sold or updated apart.
  for (const [cve, ids] of advisoriesOf) {
    if (!ids.every((id) => documents.get(id))) aside.set(cve, 'advisory_without_version');
    else for (const id of ids) documents.get(id).cves.add(cve);
  }
  // In a fixed order: of the two pages of one version, the same one is quoted at every pass.
  const key = ({ publishedAt, url }) => `${publishedAt} ${url}`;
  const releases = [...documents.values()].filter(Boolean).sort((a, b) => (key(a) < key(b) ? -1 : 1));
  return { releases, tags: releases.map(({ tag }) => tag), aside };
}

/** The other CVEs that the title or the description of `record` names. */
function othersIn(record, cve) {
  const { title, descriptions } = record?.containers?.cna ?? {};
  const text = [title, ...(descriptions ?? []).map(({ value }) => value)].join(' ').toUpperCase();
  return new Set((text.match(/\bCVE-\d{4}-\d{4,19}/g) ?? []).filter((other) => other !== cve));
}

/** What Red Hat's page on `cve` says of `product`: `{ advisories }`, or `{ reason }` when a doubt is left. */
export function standingOf(record, cve, { errata }) {
  if (record?.name !== cve) return { reason: 'advisory_of_another_product' };
  const ours = ({ product_name: name }) => new RegExp(errata.products).test(name ?? '');
  const advisories = [...new Set((record.affected_release ?? []).filter(ours).map(({ advisory }) => advisory))];
  if (advisories.length === 0) return { reason: 'advisory_of_another_product' };
  // `Affected`, `Fix deferred`, `Will not fix`, `Under investigation`, or a state still to come.
  if ((record.package_state ?? []).filter(ours).some(({ fix_state: state }) => state !== 'Not affected')) return { reason: 'component_still_affected' };
  return advisories.every((id) => ADVISORY.test(id)) ? { advisories } : { reason: 'advisory_without_version' };
}

/**
 * Whether the CVE record, written by Red Hat too but on its own days, still holds a component of the product
 * affected without a fixed build. A record older than the last advisory has not caught up, and says nothing.
 */
export function heldOpen(blocks, lastFixAt) {
  return blocks.some((block) => Date.parse(block.updatedAt) > Date.parse(lastFixAt) && block.defaultStatus !== 'unaffected'
    && !(block.versions ?? []).some(({ status }) => status === 'unaffected'));
}

/** One advisory as a release, or null when its title does not name a version of `product`. */
export function releaseOf(document, id, { errata }) {
  const { title, tracking, references } = document?.document ?? {};
  if (tracking?.id !== id) throw new Error(`${id}: Red Hat answered with another advisory, or none`);
  const [, passage, version] = new RegExp(errata.title).exec(title ?? '') ?? [];
  if (!version || Number.isNaN(Date.parse(tracking.initial_release_date))) return null;
  // What this very advisory holds as fixed, and as nothing else.
  const fixed = new Set((document.vulnerabilities ?? [])
    .filter(({ product_status: status }) => status?.fixed?.length > 0 && !status.known_affected?.length && !status.under_investigation?.length)
    .map(({ cve }) => cve));
  const links = (references ?? []).map(({ url }) => url).filter((url) => typeof url === 'string' && url.startsWith(cvePage('CVE-')));
  const items = itemsOf(document.document.notes?.find((note) => note.title === 'Details')?.text ?? '');
  return { tag: version, prerelease: false, publishedAt: tracking.initial_release_date, url: advisoryPage(id), notes: [passage, ...items, ...links].join('\n'), passage, fixed, cves: new Set() };
}

/**
 * The items of the lists of fixes in the details of an advisory, each on one line. The vendor cuts its
 * lines at 70 characters or not at all. What stands under any other title is left out.
 */
function itemsOf(text) {
  const items = [];
  let fixes = true;
  let open = false;
  for (const line of text.split(/\r\n|\n|\r/).map((each) => each.trim())) {
    if (/^\* /.test(line)) {
      open = fixes;
      if (fixes) items.push(line);
    } else if (!line) open = false;
    else if (open) items.push(`${items.pop()} ${line}`);
    else if (line.endsWith(':')) fixes = /^(?:Security|Bug) Fix(?:\(es\)|es)?:$/i.test(line);
  }
  return items;
}

/**
 * The CVEs of one advisory: `[{ cve, quote, doubt }]`. Each must be held as fixed in the data, and be named in
 * the text: at the end of an item of the list of fixes, or by the link to its page.
 */
export function readAdvisory(notes, version, { passage, fixed, cves }) {
  const lines = notes.split('\n').slice(1);
  return [...cves].map((cve) => {
    const naming = lines.filter((line) => line.startsWith('* ') && line.includes(cve));
    const item = naming.find((line) => NAMED.exec(line)?.[1].split(/,? /).includes(cve));
    const line = item ?? lines.find((other) => other === cvePage(cve));
    const quote = passage + ELISION + (line ?? cve);
    const listed = fixed.has(cve) && line && naming.every((other) => NAMED.test(other)) && quote.length <= QUOTE_LIMIT;
    return { cve, quote, doubt: listed ? naming.map(statementDoubt).find(Boolean) ?? null : 'no_fix_wording' };
  });
}

/** An item tells the flaw, in the words of the flaw: only what bears on the fix counts, and a CVE named before the end. */
function statementDoubt(item) {
  if (/CVE-\d{4}-\d/.test(item.replace(NAMED, ''))) return 'partial';
  const doubt = doubtOf(item.replace(/\bcaused by\b/i, ''));
  return doubt && !['workaround', 'conditional'].includes(doubt) ? doubt : null;
}

/**
 * The branch right after the one of `version`: `4.23` after 4.22.17. Red Hat's advisories do not say when a
 * branch opened, so none that is newer than the last fix is taken as fixed.
 */
export function nextBranch(version) {
  const [major, minor] = numbersOf(version);
  return `${major}.${minor + 1}`;
}

/** What is wrong with the description of the advisories in `products.json`, or null. */
export function errataProblem({ errata, branches }) {
  if (!errata.packages.length || !errata.packages.every((name) => /^[a-z0-9/_-]+$/.test(name))) return 'the packages of the advisories are not valid';
  if (!errata.products.startsWith('^') || !errata.title.startsWith('^') || !errata.title.endsWith('$')) return 'the patterns of the advisories must hold the start of the name, and the whole title';
  if (!/^20\d{2}-\d{2}-\d{2}$/.test(errata.since)) return 'the first day of the advisories is not valid';
  return branches.every((branch) => numbersOf(branch)?.length === 2) ? null : 'a branch of an advisory has two numbers';
}
