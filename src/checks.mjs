// The last look before publication. Any failure throws: the previous file then stays in place.

import { keyOf, namesCve, READING } from './feed.mjs';
import { isLifted, LIFTED, REASONS } from './merge.mjs';
import { historyOf } from './entries.mjs';
import { quotes } from './quotes.mjs';
import { readingProblem, readRefused, readSettings } from './reading.mjs';
import { sourceOf } from './sources.mjs';
import { versionOfTag } from './tags.mjs';
import { isComparable } from './versions.mjs';

/** Below these counts a change is ordinary: one vendor's security release can bring forty CVEs. */
export const USUAL = { added: 150, removed: 40, share: 0.2 };

/** Every version exists at the vendor, and the quote is in the vendor's own notes, word for word. */
export function checkAgainstReleases(fixes, sources) {
  for (const entry of fixes) {
    const { product, releases, tags } = sources.get(entry.product) ?? {};
    if (!product) throw new Error(`${keyOf(entry)}: the product was not read`);
    const known = new Set(tags);
    const stable = releases.filter((release) => !release.prerelease && known.has(release.tag));
    for (const version of entry.fixed) {
      const pages = stable.filter((candidate) => versionOfTag(product, candidate.tag) === version);
      if (pages.length === 0) throw new Error(`${keyOf(entry)}: ${version} is not a release of the vendor`);
      if (!pages.some(({ notes }) => namesCve(notes, entry.cve))) throw new Error(`${keyOf(entry)}: the notes of ${version} do not name the CVE`);
    }
    // The doubt bears on a branch the vendor opened, cut as the catalog cuts it, or on the one after the last fix.
    const next = sourceOf(product).nextBranch?.(entry.fixed.at(-1));
    if (next ? entry.uncertain_from !== next : entry.uncertain_from !== undefined && !historyOf(product, releases, tags).opened.has(entry.uncertain_from)) throw new Error(`${keyOf(entry)}: ${entry.uncertain_from} is not a branch of the vendor`);
    const quoted = stable.find((candidate) => candidate.url === entry.source_url);
    if (!quoted || !entry.fixed.includes(versionOfTag(product, quoted.tag))) throw new Error(`${keyOf(entry)}: the source is not the page of a fixed version`);
    if (!quotes(quoted.notes, entry.quote)) throw new Error(`${keyOf(entry)}: the quote is not in the notes`);
  }
}

/** Nothing leaves without its reason, not even a doubt (`uncertain_from`), and `added_at` never moves. */
export function checkContinuity(previous, next, withdrawn) {
  if (!previous) return;
  if (Date.parse(next.generated_at) <= Date.parse(previous.generated_at)) throw new Error('The new feed is not later than the previous one');
  const after = new Map(next.fixes.map((entry) => [keyOf(entry), entry]));
  const written = withdrawn.filter((item) => item.withdrawn_at === next.generated_at);
  const lifted = new Set(written.filter(({ reason }) => Object.hasOwn(LIFTED, reason)).map((item) => `${keyOf(item)} ${item.uncertain_from}`));
  const explained = new Set(written
    .filter((item) => Object.hasOwn(REASONS, item.reason))
    .flatMap((item) => item.fixed.map((version) => `${keyOf(item)} ${version}`)));
  for (const old of previous.fixes) {
    const entry = after.get(keyOf(old));
    if (entry && entry.added_at !== old.added_at) throw new Error(`${keyOf(old)}: added_at moved`);
    if (entry && isLifted(old, entry) && !lifted.has(`${keyOf(old)} ${old.uncertain_from}`)) throw new Error(`${keyOf(old)}: the doubt from ${old.uncertain_from} on left without a reason`);
    for (const version of old.fixed) {
      if (!entry?.fixed.includes(version) && !explained.has(`${keyOf(old)} ${version}`)) throw new Error(`${keyOf(old)}: ${version} left without a reason`);
    }
  }
}

/** The feed in place, without the products a person took out of `products.json`: their leaving is no accident. */
export const stillRead = (previous, products) => previous && { ...previous, fixes: previous.fixes.filter(({ product }) => Object.hasOwn(products, product)) };

/** What changes between two feeds, counted in fixed versions, and the products that lose most of their entries. */
export function volumeOf(previous, next) {
  const [before, after] = [previous?.fixes ?? [], next.fixes].map((fixes) => new Set(fixes.flatMap((entry) => entry.fixed.map((version) => `${keyOf(entry)} ${version}`))));
  const kept = new Set(next.fixes.map(keyOf));
  const emptied = Object.entries(Object.groupBy(previous?.fixes ?? [], ({ product }) => product))
    .filter(([, fixes]) => { const lost = fixes.filter((entry) => !kept.has(keyOf(entry))).length; return lost > 2 && lost > fixes.length / 2; })
    .map(([product]) => product);
  return { before: before.size, added: [...after].filter((key) => !before.has(key)).length, removed: [...before].filter((key) => !after.has(key)).length, emptied };
}

/**
 * A sudden wave, or a product that empties, is more likely a mistake than news. A person can let it
 * through (`accept_volume`), after reading the counts printed just before. The first feed asks for it too.
 */
export function checkVolume(previous, next, accepted) {
  if (accepted) return;
  if (!previous) throw new Error('No feed in place: a person must accept the first one');
  const { before, added, removed, emptied } = volumeOf(previous, next);
  if (added > Math.max(USUAL.added, before * USUAL.share)) throw new Error(`Unusual volume: ${added} fixed versions added`);
  if (removed > Math.max(USUAL.removed, before * USUAL.share / 2)) throw new Error(`Unusual volume: ${removed} fixed versions removed`);
  if (emptied.length > 0) throw new Error(`Most entries left: ${emptied.join(', ')}`);
}

/** CVE.org never takes a record back: it marks it rejected. One that is gone means the source is failing. */
export function checkRecords(previous, records) {
  for (const { cve } of previous?.fixes ?? []) if (records.get(cve) === null) throw new Error(`${cve}: its record was published, and CVE.org no longer finds it`);
}

/**
 * A release that gave an entry still has its notes. Empty ones look like an outage; a person can say the
 * vendor did it (`accept_volume`).
 */
export function checkNotes(previous, sources, accepted) {
  if (accepted) return;
  for (const { product: key, fixed } of previous?.fixes ?? []) {
    const { product, releases } = sources.get(key) ?? { releases: [] };
    const emptied = releases.find(({ tag, notes }) => !notes.trim() && fixed.includes(versionOfTag(product, tag)));
    if (emptied) throw new Error(`${key}: the notes of ${versionOfTag(product, emptied.tag)} gave an entry, and are now empty`);
  }
}

/**
 * What can be checked without the network, right before signing: the entry belongs to a product read
 * here, and its versions are digits and dots, unless its vendor writes them otherwise. The format allows others
 * everywhere: a tag prefix left in place (`v13.2.9`) would lose the verdict without an error.
 */
export function checkProducts(fixes, products, reading = { settings: readSettings(), refused: readRefused() }) {
  for (const entry of fixes) {
    const product = Object.hasOwn(products, entry.product) ? products[entry.product] : null;
    if (!product) throw new Error(`${keyOf(entry)}: products.json does not list this product`);
    const source = sourceOf(product);
    if (entry.method === READING) {
      const unread = readingProblem(entry, reading);
      if (unread) throw new Error(`${keyOf(entry)}: ${unread}`);
    } else if (entry.status !== 'confirmed' || entry.method !== source.method) throw new Error(`${keyOf(entry)}: the robot does not write this status or method`);
    if (!source.anyNumbering && !isComparable(entry)) throw new Error(`${keyOf(entry)}: the robot writes versions of digits and dots only`);
    const problem = source.pageProblem(product, entry);
    if (problem) throw new Error(`${keyOf(entry)}: the source is not ${problem}`);
  }
}

/** Every address that is new since the previous file answers. */
export async function checkLinks(previous, next, request) {
  const known = new Set((previous?.fixes ?? []).map((entry) => entry.source_url));
  const queue = [...new Set(next.fixes.map((entry) => entry.source_url))].filter((url) => !known.has(url));
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let url = queue.pop(); url; url = queue.pop()) {
      const status = await request(url);
      if (status !== 200) throw new Error(`A source answers ${status}: ${url}`);
    }
  }));
}
