// Reads what the vendors publish and writes the next feed, unsigned, in a folder: node build.mjs <folder>
// Needs GITHUB_TOKEN (read access to public repositories is enough). When `reading.json` turns the reading by a
// model on, ANTHROPIC_API_KEY pays for it.
// It prints counts, product keys and CVE numbers only: the text of the notes never reaches the log.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { checkAgainstPages, readPages, splitByPages } from './src/advisories.mjs';
import { checkAgainstReleases, checkContinuity, checkLinks, checkNotes, checkRecords, checkVolume, stillRead, volumeOf } from './src/checks.mjs';
import { readCisco } from './src/cisco.mjs';
import { doubtInNotes, entryFor, whyLifted } from './src/entries.mjs';
import { PROBLEMS } from './src/evidence.mjs';
import { hold, readFailing, whyOf, withoutPrecautions } from './src/failing.mjs';
import { instant, keyOf, parse, READING, serialize } from './src/feed.mjs';
import { withRetries } from './src/github.mjs';
import { merge, REASONS } from './src/merge.mjs';
import { candidatesOf, readRecords, readSources } from './src/pass.mjs';
import { readPrevious, readWithdrawn, ROOT, writeWithdrawn } from './src/place.mjs';
import { readProducts } from './src/products.mjs';
import { askClaude, isRefused, readAside, readerWith, readLocal, readReadings, readRefused, readSettings } from './src/reading.mjs';

const folder = process.argv[2];
const token = process.env.GITHUB_TOKEN;
const modelKey = process.env.ANTHROPIC_API_KEY;
delete process.env.ANTHROPIC_API_KEY;
if (!folder || !token) {
  console.error('Usage: GITHUB_TOKEN=… node build.mjs <folder>');
  process.exit(2);
}

// Taken before anything is read: a branch that opens during the pass is later than the feed.
const now = instant(new Date());
const products = readProducts();
const settings = readSettings();
if (settings.enabled && !modelKey) throw new Error('reading.json turns the reading on, and ANTHROPIC_API_KEY is missing');
const failingBefore = readFailing(new URL('feed/sources.json', ROOT));
const previous = withoutPrecautions(readPrevious(), failingBefore);
const withdrawnBefore = readWithdrawn(new URL('feed/withdrawn.json', ROOT));

const [paged, others] = splitByPages(products);
const { sources, failed } = await readSources(others, token);
const candidates = candidatesOf(sources);

// The notes alone already set some aside: their records are not worth a request.
const wanted = candidates.filter(({ mentions, history }) => !doubtInNotes(mentions, history) || settings.enabled);
const records = await readRecords(wanted.map(({ cve }) => cve));
checkRecords(previous, records);

const entries = [];
const cleared = new Map();
const reasons = new Map();
const setAside = [];
const left = [];
for (const candidate of candidates) {
  const { entry, reason, cleared: branches } = entryFor({ ...candidate, record: records.get(candidate.cve) ?? null });
  if (entry) {
    entries.push(entry);
    cleared.set(keyOf(entry), branches);
  } else {
    const item = { cve: candidate.cve, product: candidate.productKey, reason, named_in: candidate.mentions.map((mention) => mention.version) };
    reasons.set(keyOf(item), reason);
    setAside.push(item);
    left.push({ candidate, reason });
  }
}

// The source itself can leave a CVE in doubt, before any release is read.
for (const [key, { aside }] of sources) {
  for (const [cve, reason] of aside) {
    reasons.set(keyOf({ product: key, cve }), reason);
    setAside.push({ cve, product: key, reason, named_in: [] });
  }
}

// What the model points at enters once the code has checked it: the quote, the version, the product.
const refused = readRefused();
const reader = settings.enabled ? readerWith({ readings: readReadings(new URL('feed/readings.json', ROOT)), local: readLocal(), refused, settings, asked: (request) => askClaude(request, modelKey), now }) : null;
const pages = { entries: [], aside: [], questions: [] };
if (reader) {
  let found = null;
  try {
    found = await readCisco(paged, Date.parse(now));
  } catch (error) {
    for (const key of Object.keys(paged)) failed.set(key, whyOf(error));
  }
  if (found) {
    checkRecords(previous && { fixes: previous.fixes.filter(({ product }) => Object.hasOwn(paged, product)) }, found.records);
    Object.assign(pages, await readPages({ found, products: paged, reader, published: new Set(previous?.fixes.map(keyOf)) }));
  }
  const notes = await readAside({ left, records, reader });
  entries.push(...notes.entries);
  for (const [key, branches] of notes.cleared) cleared.set(key, branches);
  // Nobody answers for these pages: as when Cisco does not, what is published stays, and the alarm rings in time.
  if (reader.outage()) for (const key of Object.keys(paged)) failed.set(key, failed.get(key) ?? reader.outage());
  else entries.push(...pages.entries);
  for (const { page, ...item } of pages.aside) {
    if (Object.hasOwn(REASONS, item.reason)) reasons.set(keyOf(item), item.reason);
    setAside.push({ ...item, named_in: [page] });
  }
  for (const key of reader.apart) reasons.set(key, 'readings_disagree');
  for (const key of reader.refused) reasons.set(key, 'taken_back');
  const { count, both, problems } = reader;
  console.log(`Read by the model: ${count.questions} questions, ${count.asked} asked in this pass, ${count.failed} without an answer, ${count.entries} entries.`);
  console.log(`Answered by the local model: ${both.local}. Where both have read: ${both.agreed} agreed, ${both.alone} with one of them silent, ${both.apart} different.`);
  for (const key of reader.apart) console.log(`Two different answers, so nothing enters: ${key}.`);
  for (const [problem, number] of Object.entries(problems)) console.log(`Discarded for ${PROBLEMS[problem]}: ${number}.`);
}

// What could not be read stays as it was published.
const { entries: published, failing } = hold({ previous, failed, before: failingBefore, products, now });
// The switch and `refused.json` count for them too.
const held = published.filter((entry) => {
  const reason = entry.method !== READING ? null : !settings.enabled ? 'reading_off' : isRefused(entry, refused) ? 'taken_back' : null;
  if (reason) reasons.set(keyOf(entry), reason);
  return !reason;
});
entries.push(...held);
if (!settings.enabled) for (const entry of previous?.fixes ?? []) if (Object.hasOwn(paged, entry.product)) reasons.set(keyOf(entry), 'reading_off');
for (const { product, since, why } of failing) {
  const line = `${product} could not be read, since ${since}: ${why}. Its ${held.filter((entry) => entry.product === product).length} entries stay.`;
  console.log(process.env.GITHUB_ACTIONS ? `::warning title=A source could not be read::${line}` : line);
}

const { fixes, withdrawn } = merge({ previous, entries, reasons, products, withdrawn: withdrawnBefore, now, whyLifted: (from, entry) => whyLifted(from, entry, cleared.get(keyOf(entry)), sources.get(entry.product)?.history) });
const text = serialize({ generated_at: now, fixes });
const next = parse(text);

// Before the checks: a person who accepts an unusual volume has read what it is.
const count = (items, field) => Object.entries(Object.groupBy(items, (item) => item[field])).map(([name, group]) => `${name} ${group.length}`).sort().join(', ');
console.log(`Entries: ${next.fixes.length} (previous: ${previous?.fixes.length ?? 0}). Withdrawals written in this pass: ${withdrawn.length - withdrawnBefore.length}.`);
const compared = stillRead(previous, products);
const volume = volumeOf(compared, next);
console.log(`Fixed versions: ${volume.added} added, ${volume.removed} removed, ${volume.before} before.`);
console.log(`By product: ${count(next.fixes, 'product')}`);
console.log(`Set aside: ${setAside.length}. By reason: ${count(setAside, 'reason')}`);

const [onPages, onReleases] = [true, false].map((paging) => next.fixes.filter(({ product }) => !failed.has(product) && Object.hasOwn(paged, product) === paging));
checkAgainstReleases(onReleases, sources);
checkAgainstPages(onPages, pages.questions);
checkContinuity(previous, next, withdrawn);
checkNotes(previous, sources, process.env.ACCEPT_VOLUME === 'true');
checkVolume(compared, next, process.env.ACCEPT_VOLUME === 'true');
// Cisco answers 200 to any address of an advisory. Its data name the page: that is checked when it is read.
await checkLinks(previous, { fixes: onReleases }, (url) => withRetries(async () => {
  const { status } = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(30_000) });
  if (status === 429 || status >= 500) throw new Error(`GitHub answered ${status}`);
  return status;
}));

mkdirSync(folder, { recursive: true });
writeFileSync(join(resolve(folder), 'feed.json'), text);
writeFileSync(join(resolve(folder), 'withdrawn.json'), writeWithdrawn(withdrawn));
writeFileSync(join(resolve(folder), 'sources.json'), writeWithdrawn(failing));
writeFileSync(join(resolve(folder), 'set-aside.json'), writeWithdrawn(setAside));
if (reader) writeFileSync(join(resolve(folder), 'readings.json'), writeWithdrawn(reader.kept.sort((a, b) => (a.fingerprint < b.fingerprint ? -1 : 1))));
