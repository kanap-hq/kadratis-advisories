// Asks the local model of reading.json what no pass has read yet: node read-local.mjs <server>
// <server> is the address of a model on this machine, http://127.0.0.1:8092 for example. The vendors are read as in a
// pass, and nothing else leaves this machine. The answers go to local-readings.json, for a person to look at and
// commit. Run it again after a stop: it goes on from there. It prints counts, product keys and CVE numbers only.

import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { readPages, splitByPages } from './src/advisories.mjs';
import { readCisco } from './src/cisco.mjs';
import { entryFor } from './src/entries.mjs';
import { PROBLEMS } from './src/evidence.mjs';
import { instant } from './src/feed.mjs';
import { askLocal } from './src/local.mjs';
import { candidatesOf, readRecords, readSources } from './src/pass.mjs';
import { ROOT, writeWithdrawn } from './src/place.mjs';
import { readProducts } from './src/products.mjs';
import { fingerprintOf, readAside, readerWith, readLocal, readReadings, readRefused, readSettings } from './src/reading.mjs';

const FILE = new URL('local-readings.json', ROOT);
const server = process.argv[2];
const settings = readSettings();
if (!server || !settings.local) {
  console.error(server ? 'reading.json names no local model' : 'Usage: node read-local.mjs <server>');
  process.exit(2);
}
const token = process.env.GITHUB_TOKEN || execFileSync('gh', ['auth', 'token'], { encoding: 'utf8' }).trim();

const now = instant(new Date());
const before = readLocal();
/** An answer that cannot be read is none: a pass then asks Claude. */
const save = (readings) => writeFileSync(FILE, writeWithdrawn([...new Map(readings.filter(({ verdict }) => verdict !== 'none').map((reading) => [reading.fingerprint, reading])).values()].sort((a, b) => (a.fingerprint < b.fingerprint ? -1 : 1))));
const ask = askLocal(server);
const local = readerWith({
  readings: before, refused: readRefused(), settings: { ...settings, ...settings.local, local: undefined, per_pass: Infinity }, now,
  asked: (request) => {
    save([...before, ...local.kept]);
    if (local.count.asked % 10 === 0) console.log(`${new Date().toISOString().slice(11, 19)} ${local.count.asked} asked, ${local.count.entries} entries`);
    return ask(request);
  },
});
const paid = new Set(readReadings(new URL('feed/readings.json', ROOT)).map(({ fingerprint }) => fingerprint));
const isPaid = (question) => paid.has(fingerprintOf(question, settings));
// What both have read stays in the file: the passes compare the two.
const reader = { ...local, isRead: (question) => isPaid(question) || local.isRead(question), read: (question, use) => (isPaid(question) && !local.isRead(question) ? { why: 'read_by_claude' } : local.read(question, use)) };

// Red Hat's advisories have a fixed form, that leaves a model nothing to read.
const [paged, others] = splitByPages(Object.fromEntries(Object.entries(readProducts()).filter(([, product]) => !product.errata)));
const [{ sources, failed }, found] = await Promise.all([readSources(others, token), readCisco(paged, Date.parse(now))]);
const candidates = candidatesOf(sources);
const records = await readRecords(candidates.map(({ cve }) => cve));
const left = candidates.map((candidate) => ({ candidate, reason: entryFor({ ...candidate, record: records.get(candidate.cve) ?? null }).reason })).filter(({ reason }) => reason);

const pages = await readPages({ found, products: paged, reader });
const notes = await readAside({ left, records, reader });
const entries = [...pages.entries, ...notes.entries];

// What nobody asks any more leaves the file, unless a source is missing today.
const whole = failed.size === 0 && !local.outage();
save(whole ? local.kept : [...before, ...local.kept]);
const count = (items) => Object.entries(Object.groupBy(items, (item) => item)).map(([name, group]) => `${name} ${group.length}`).sort().join(', ');
for (const [key, why] of failed) console.log(`${key} could not be read: ${why}. Its answers stay in the file.`);
if (local.outage()) console.log(`The local model does not answer: ${local.outage()}. Run it again to go on.`);
console.log(`Questions: ${local.count.questions}, of which ${local.count.asked} asked now, ${local.count.failed} without an answer that can be read. Read by Claude already: ${paid.size}.`);
console.log(`Answers: ${count(local.kept.map(({ verdict }) => verdict))}.`);
for (const [problem, number] of Object.entries(local.problems)) console.log(`Discarded for ${PROBLEMS[problem]}: ${number}.`);
console.log(`Entries: ${entries.length}, ${entries.reduce((sum, { fixed }) => sum + fixed.length, 0)} versions. By product: ${count(entries.map(({ product }) => product))}`);
process.exitCode = whole ? 0 : 1;
