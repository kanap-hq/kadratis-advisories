// What a pass reads before it decides anything: the vendors, then the CVE records.

import { readRecord } from './cve.mjs';
import { historyOf, mentionsOf } from './entries.mjs';
import { whyOf } from './failing.mjs';
import { sourceOf } from './sources.mjs';

/** Runs `task` on every item, a few at a time. The first failure stops them all. */
export async function each(items, size, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length > 0) await task(queue.shift());
  }));
}

/**
 * `sources`: product key → what its vendor says, `{ product, releases, tags, history, aside }`. `failed`: product
 * key → why it could not be read. One that fails does not stop the others; when none answers, the pass stops.
 */
export async function readSources(products, token, read = (product) => sourceOf(product).read(product, token)) {
  const [sources, failed] = [new Map(), new Map()];
  await each(Object.entries(products), 4, async ([key, product]) => {
    try {
      const { releases, tags, tagDates, aside = new Map() } = await read(product);
      if (releases.length === 0 || tags.length === 0) throw new Error('no release or no tag read');
      const history = historyOf(product, releases, tags, tagDates);
      sources.set(key, { product, releases, tags, history, aside });
    } catch (error) {
      failed.set(key, whyOf(error));
    }
  });
  if (sources.size === 0) throw new Error(`No source could be read: ${[...failed].map(([key, why]) => `${key}, ${why}`).join('; ')}`);
  return { sources, failed };
}

/** Every CVE the releases name: `[{ cve, productKey, product, mentions, history }]`. */
export function candidatesOf(sources) {
  return [...sources].flatMap(([productKey, { product, history }]) => [...mentionsOf(history)].map(([cve, mentions]) => ({ cve, productKey, product, mentions, history })));
}

/** CVE → its record, or null when CVE.org does not publish it. */
export async function readRecords(cves) {
  const records = new Map();
  await each(new Set(cves), 12, async (cve) => records.set(cve, await readRecord(cve)));
  return records;
}
