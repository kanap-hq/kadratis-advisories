// The trial of a model on CVEs whose answer is known, before anybody turns the reading on.

import { createHash } from 'node:crypto';
import { blocksOf, isBounded, statusInBlock } from './cve.mjs';
import { doubtInNotes, entryFor } from './entries.mjs';
import { answerIn, ask, entryFrom, questionFor, READABLE, requestFor } from './reading.mjs';
import { compareVersions } from './versions.mjs';

const MONTH = 30 * 24 * 60 * 60 * 1000;

/** The versions among those the notes name that the CVE record holds as the first fixed ones. Null when it cannot say. */
function fixedForTheRecord({ product, mentions, history }, record) {
  const blocks = record?.cveMetadata?.state === 'PUBLISHED' ? blocksOf(record, product) : [];
  if (!blocks.some(isBounded)) return null;
  const said = (version) => blocks.map((block) => statusInBlock(block, version));
  const fixed = [];
  for (const { version } of mentions) {
    const before = history.versions.filter((other) => compareVersions(other, version) < 0 && history.branch(other) === history.branch(version)).at(-1);
    // Without a version below it in its branch, nothing shows where the fix came.
    if (!before || [...said(version), ...said(before)].includes('unreadable')) return null;
    if (said(before).includes('affected') && !said(version).includes('affected')) fixed.push(version);
  }
  return fixed.sort(compareVersions);
}

/**
 * The CVEs whose answer is known, the hard ones first: `[{ candidate, record, expected, hard }]`. Hard: the
 * wording was left aside, as those the model will read, and the record gives the versions. Easy: the rules settled it.
 */
export function knownAnswers(candidates, records, size) {
  const [hard, easy] = [[], []];
  for (const candidate of candidates) {
    const record = records.get(candidate.cve) ?? null;
    const doubt = doubtInNotes(candidate.mentions, candidate.history);
    if (doubt && READABLE.has(doubt) && candidate.mentions.every((mention) => mention.doubt === null || READABLE.has(mention.doubt))) {
      const expected = fixedForTheRecord(candidate, record);
      if (expected) hard.push({ candidate, record, expected, hard: true });
    } else if (!doubt) {
      const { entry } = entryFor({ ...candidate, record });
      if (entry) easy.push({ candidate, record, expected: entry.fixed, hard: false });
    }
  }
  // An order that depends on nothing anybody chose, and that is the same tomorrow.
  const rank = ({ candidate }) => createHash('sha256').update(`${candidate.productKey} ${candidate.cve}`).digest('hex');
  const mixed = (list) => list.sort((a, b) => (rank(a) < rank(b) ? -1 : 1));
  const first = mixed(hard).slice(0, Math.max(Math.ceil(size * 0.7), size - easy.length));
  return [...first, ...mixed(easy).slice(0, size - first.length)];
}

/** How many CVEs left aside today would be asked, and how many of them were announced in the last 30 days. */
export function openQuestions(candidates, records, now) {
  const open = candidates.filter((candidate) => questionFor(candidate, doubtInNotes(candidate.mentions, candidate.history), records.get(candidate.cve)));
  const recent = open.filter(({ mentions }) => Math.max(...mentions.map(({ publishedAt }) => Date.parse(publishedAt))) > now - MONTH);
  return { open: open.length, recent: recent.length };
}

/**
 * The record without its versions. Those the model will read have none: with them, the rules would catch its
 * mistakes in the trial, and let them through afterwards.
 */
function blinded(record) {
  const affected = (container) => (container?.affected ?? []).map(({ versions, defaultStatus, ...named }) => named);
  const { cna, adp = [] } = record.containers;
  return { ...record, containers: { cna: { ...cna, affected: affected(cna) }, adp: adp.map((each) => ({ ...each, affected: affected(each) })) } };
}

/**
 * One known CVE against the model: `right`, `silent` (it said less, which misleads nobody) or `wrong`: a version it
 * calls fixed that is not. Only what would have entered the feed counts, after every check. `answered` says
 * whether a response could be read at all.
 */
export async function tryOne({ candidate, record, expected, hard }, settings, asked) {
  const about = { cve: candidate.cve, product: candidate.productKey, hard, expected };
  const question = ask(candidate);
  if (!question) return { ...about, outcome: 'silent', answered: false, given: [], usage: null };
  const response = await asked(requestFor(question, settings));
  const answer = answerIn(response);
  const given = entryFrom(answer, candidate, blinded(record))?.entry.fixed ?? [];
  const wrong = given.some((version) => !expected.includes(version));
  const outcome = wrong ? 'wrong' : given.length === expected.length ? 'right' : 'silent';
  return { ...about, outcome, answered: answer !== null, given, usage: response?.usage ?? null };
}

/** Dollars, at the prices given per million tokens. */
export function costOf(results, { input, output }) {
  return results.reduce((sum, { usage }) => sum + ((usage?.input_tokens ?? 0) * input + (usage?.output_tokens ?? 0) * output) / 1e6, 0);
}
