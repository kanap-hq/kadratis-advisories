// Reads the vendors' release notes and writes the next feed, unsigned, in a folder: node build.mjs <folder>
// Needs GITHUB_TOKEN (read access to public repositories is enough). Holds no other secret.
// It prints counts, product keys and CVE numbers only: the text of the notes never reaches the log.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { checkAgainstReleases, checkContinuity, checkLinks, checkNotes, checkRecords, checkVolume, volumeOf } from './src/checks.mjs';
import { readRecord } from './src/cve.mjs';
import { doubtInNotes, entryFor, historyOf, mentionsOf, whyLifted } from './src/entries.mjs';
import { instant, keyOf, parse, serialize } from './src/feed.mjs';
import { withRetries } from './src/github.mjs';
import { merge } from './src/merge.mjs';
import { readPrevious, readWithdrawn, ROOT, writeWithdrawn } from './src/place.mjs';
import { readProducts } from './src/products.mjs';
import { sourceOf } from './src/sources.mjs';

const folder = process.argv[2];
const token = process.env.GITHUB_TOKEN;
if (!folder || !token) {
  console.error('Usage: GITHUB_TOKEN=… node build.mjs <folder>');
  process.exit(2);
}

/** Runs `task` on every item, a few at a time. The first failure stops the pass. */
async function each(items, size, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length > 0) await task(queue.shift());
  }));
}

// Taken before anything is read: a branch that opens during the pass is later than the feed.
const now = instant(new Date());
const products = readProducts();
const previous = readPrevious();
const withdrawnBefore = readWithdrawn(new URL('feed/withdrawn.json', ROOT));

const sources = new Map();
await each(Object.entries(products), 4, async ([key, product]) => {
  const { releases, tags, tagDates, aside = new Map() } = await sourceOf(product).read(product, token);
  if (releases.length === 0 || tags.length === 0) throw new Error(`${key}: no release or no tag read`);
  const history = historyOf(product, releases, tags, tagDates);
  sources.set(key, { product, releases, tags, history, aside });
});

const candidates = [];
for (const [key, { product, history }] of sources) {
  for (const [cve, mentions] of mentionsOf(history)) candidates.push({ cve, productKey: key, product, mentions, history });
}

// The notes alone already set some aside: their records are not worth a request.
const records = new Map();
const wanted = new Set(candidates.filter(({ mentions, history }) => !doubtInNotes(mentions, history)).map(({ cve }) => cve));
await each(wanted, 12, async (cve) => records.set(cve, await readRecord(cve)));
checkRecords(previous, records);

const entries = [];
const cleared = new Map();
const reasons = new Map();
const setAside = [];
for (const candidate of candidates) {
  const { entry, reason, cleared: branches } = entryFor({ ...candidate, record: records.get(candidate.cve) ?? null });
  if (entry) {
    entries.push(entry);
    cleared.set(keyOf(entry), branches);
  } else {
    const item = { cve: candidate.cve, product: candidate.productKey, reason, named_in: candidate.mentions.map((mention) => mention.version) };
    reasons.set(keyOf(item), reason);
    setAside.push(item);
  }
}

// The source itself can leave a CVE in doubt, before any release is read.
for (const [key, { aside }] of sources) {
  for (const [cve, reason] of aside) {
    reasons.set(keyOf({ product: key, cve }), reason);
    setAside.push({ cve, product: key, reason, named_in: [] });
  }
}

const { fixes, withdrawn } = merge({ previous, entries, reasons, products, withdrawn: withdrawnBefore, now, whyLifted: (from, entry) => whyLifted(from, entry, cleared.get(keyOf(entry)), sources.get(entry.product).history) });
const text = serialize({ generated_at: now, fixes });
const next = parse(text);

// Before the checks: a person who accepts an unusual volume has read what it is.
const count = (items, field) => Object.entries(Object.groupBy(items, (item) => item[field])).map(([name, group]) => `${name} ${group.length}`).sort().join(', ');
console.log(`Entries: ${next.fixes.length} (previous: ${previous?.fixes.length ?? 0}). Withdrawals written in this pass: ${withdrawn.length - withdrawnBefore.length}.`);
const volume = volumeOf(previous, next);
console.log(`Fixed versions: ${volume.added} added, ${volume.removed} removed, ${volume.before} before.`);
console.log(`By product: ${count(next.fixes, 'product')}`);
console.log(`Set aside: ${setAside.length}. By reason: ${count(setAside, 'reason')}`);

checkAgainstReleases(next.fixes, sources);
checkContinuity(previous, next, withdrawn);
checkNotes(previous, sources, process.env.ACCEPT_VOLUME === 'true');
checkVolume(previous, next, process.env.ACCEPT_VOLUME === 'true');
await checkLinks(previous, next, (url) => withRetries(async () => {
  const { status } = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(30_000) });
  if (status === 429 || status >= 500) throw new Error(`GitHub answered ${status}`);
  return status;
}));

mkdirSync(folder, { recursive: true });
writeFileSync(join(resolve(folder), 'feed.json'), text);
writeFileSync(join(resolve(folder), 'withdrawn.json'), writeWithdrawn(withdrawn));
writeFileSync(join(resolve(folder), 'set-aside.json'), writeWithdrawn(setAside));
