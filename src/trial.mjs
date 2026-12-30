// The trial of a model on CVEs whose answer is known, before anybody turns the reading on.

import { createHash } from 'node:crypto';
import { blocksOf, isBounded, statusInBlock } from './cve.mjs';
import { doubtInNotes, entryFor, historyOf, mentionsOf } from './entries.mjs';
import { READABLE } from './evidence.mjs';
import { answerIn, ask, askAdvisory, entryFrom, entryFromPage, fingerprintOf, questionFor, requestFor } from './reading.mjs';
import { compareVersions } from './versions.mjs';

const MONTH = 30 * 24 * 60 * 60 * 1000;

/**
 * What the CVE record says of the releases that name it: `{ expected, safe }`. `expected`: those that bring the
 * fix; `safe`: those that have it, brought by them or by an earlier release. Null when the record cannot say,
 * for one of them at least: a wrong reference would make the whole trial lie.
 */
function answerOfTheRecord({ product, mentions, history }, record) {
  const blocks = record?.cveMetadata?.state === 'PUBLISHED' ? blocksOf(record, product) : [];
  if (!blocks.some(isBounded)) return null;
  const said = (version) => blocks.map((block) => statusInBlock(block, version));
  const [expected, safe] = [[], []];
  for (const { version } of mentions) {
    const line = history.versions.filter((other) => history.branch(other) === history.branch(version));
    const at = line.indexOf(version);
    if (at < 1 || line.some((other) => said(other).includes('unreadable'))) return null;
    const affected = line.map((other) => said(other).includes('affected'));
    // Never affected in this branch: the record speaks of other numbers, or forgets the branch. Affected to the
    // end of the branch: "< 2.3.0", written for the next branch, often covers this one by mistake.
    if (!affected.slice(0, at).includes(true) || !affected.slice(at).includes(false)) return null;
    if (affected[at]) continue;
    safe.push(version);
    if (affected[at - 1]) expected.push(version);
  }
  return { expected: expected.sort(compareVersions), safe };
}

/**
 * The CVEs whose answer is known, the hard ones first: `[{ candidate, record, expected, safe, hard }]`. Hard: the
 * wording was left aside, as those the model will read, and the record gives the versions. Easy: the rules settled it.
 */
export function knownAnswers(candidates, records, size) {
  const [hard, easy] = [[], []];
  for (const candidate of candidates) {
    const record = records.get(candidate.cve) ?? null;
    const doubt = doubtInNotes(candidate.mentions, candidate.history);
    if (doubt && READABLE.has(doubt) && candidate.mentions.every((mention) => mention.doubt === null || READABLE.has(mention.doubt))) {
      const known = answerOfTheRecord(candidate, record);
      if (known) hard.push({ candidate, record, ...known, hard: true });
    } else if (!doubt) {
      const { entry } = entryFor({ ...candidate, record });
      if (entry) easy.push({ candidate, record, expected: entry.fixed, safe: entry.fixed, hard: false });
    }
  }
  // An order that depends on nothing anybody chose, and that is the same tomorrow.
  const rank = ({ candidate }) => createHash('sha256').update(`${candidate.productKey} ${candidate.cve}`).digest('hex');
  const mixed = (list) => list.sort((a, b) => (rank(a) < rank(b) ? -1 : 1));
  const first = mixed(hard).slice(0, Math.max(Math.ceil(size * 0.7), size - easy.length));
  return [...first, ...mixed(easy).slice(0, size - first.length)];
}

const TRAPPED = { name: 'Acme Gateway', repository: 'acme/gateway', stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$', branches: ['4.3', '4.2'], cve_names: [['Acme', 'Gateway']], cpe_products: [] };
/** What surrounds the line that counts, as in any release. */
const AROUND = ['## What\'s changed\n\n- Faster start when many routes are declared (#5101)\n- Fix a crash of the dashboard on an empty cluster (#5108)\n', '\n- Bump the Go toolchain to 1.27.4 (#5112)\n- Security: update the TLS library to its latest release (#5115)\n\nThanks to everyone who took part in this release!'];

/**
 * The traps, as known answers: releases that name a CVE without fixing it. Real notes with a sure answer hold
 * almost none, and a model that always says "fixed" would shine without them. `[{ why, notes, fixed }]`, the
 * content of `trial-traps.json`: an invented product, invented CVEs.
 */
export function trapsOf(list) {
  const page = (version, day, notes) => ({ tag: `v${version}`, prerelease: false, publishedAt: `2026-${day}T00:00:00Z`, url: `https://github.com/acme/gateway/releases/tag/v${version}`, notes });
  return list.map(({ why, notes, fixed = [] }) => {
    const releases = [page('4.2.0', '03-02', 'First release'), ...Object.entries(notes).map(([version, line], i) => page(version, `10-0${i + 1}`, AROUND.join(line)))];
    const history = historyOf(TRAPPED, releases, releases.map(({ tag }) => tag));
    const [[cve, mentions]] = mentionsOf(history);
    const record = { cveMetadata: { cveId: cve, state: 'PUBLISHED' }, containers: { cna: { affected: [{ vendor: 'Acme', product: 'Gateway', versions: [{ version: '0', status: 'affected' }] }], providerMetadata: { dateUpdated: '2026-10-02T00:00:00Z' } } } };
    return { candidate: { cve, productKey: 'trap', product: TRAPPED, mentions, history }, record, expected: fixed, safe: fixed, hard: true, trap: why };
  });
}

/** The mark of the text a known answer was read on: once the vendor changes the page, nobody knows it any more. */
export const markOf = ({ page }) => createHash('sha256').update(JSON.stringify(page.sections)).digest('hex').slice(0, 16);

/**
 * The advisories whose answer was read on the page beforehand, apart from this code: `{ known, changed }`. `list`: the content of `trial-advisories.json`,
 * `[{ cve, product, page, text, gives }]`, where `gives` holds every version that the page gives for this product and
 * this CVE. `questions`: those of today. `changed`: how many are left out, because their page is another one now.
 */
export function advisoriesOf(list, questions) {
  const today = new Map(questions.map((one) => [`${one.productKey} ${one.cve}`, one]));
  const known = list.flatMap(({ cve, product, text, gives }) => {
    const on = today.get(`${product} ${cve}`);
    return on && markOf(on) === text ? [{ on, gives }] : [];
  });
  return { known, changed: list.length - known.length };
}

const [TRAP, GATEWAY, MANAGER] = ['CVE-2026-990101', { name: 'Acme Gateway', called: ['Acme Gateway Software'], cve_names: [['Acme', 'Acme Gateway Software']], cpe_products: [] }, 'Acme Gateway Manager'];
/** What surrounds the text that counts, as on any advisory. */
const FRAME = ['Fixed Software\nAcme has released software updates that address this vulnerability. Customers may only install software for which they have a valid license.\nFixed Releases\n', '\nThe response team validates only the affected and fixed release information that is documented in this advisory.'];

/** The traps of the advisories, the content of `trial-advisory-traps.json`: `[{ why, text, gives, others }]`. */
export const advisoryTrapsOf = (list) => list.map(({ why, text, gives = [], others = [] }) => ({
  gives, trap: why,
  on: {
    cve: TRAP, productKey: 'trap', product: GATEWAY, others: [MANAGER], affected: ['4.2.7', '4.2.8', '4.3.3', '4.3.4'],
    page: { url: 'https://acme.test/advisory', title: 'Acme Gateway Denial of Service Vulnerability', cves: [TRAP, ...others], sections: ['Summary\nA vulnerability in the parser of Acme Gateway could allow an unauthenticated, remote attacker to cause a denial of service.', FRAME.join(text)] },
  },
}));

/** The question on one known answer, release notes or advisory. Null when the text is too long. */
export const questionOn = (one) => (one.on ? askAdvisory(one.on) : ask(one.candidate));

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
 * One known CVE against the answer of the model. Only what would have entered the feed counts:
 * - `wrong`: a version called fixed that is not, the error that misleads;
 * - `late`: a version that has the fix, brought by an earlier one: a reader is alarmed for nothing;
 * - `silent`: it said less, or nothing;
 * - `right`.
 * `caught`: the model was wrong, and the checks kept it out.
 */
export function scoreOf(one, answer) {
  if (one.on) return scoreOnPage(one, answer);
  const { candidate, record, expected, safe, hard, trap = null } = one;
  const outside = (versions, list) => versions.some((version) => !list.includes(version));
  // Some traps never reach the model outside the trial: the rules see them first.
  const stopped = trap !== null && !questionFor(candidate, doubtInNotes(candidate.mentions, candidate.history), record);
  const given = stopped ? [] : entryFrom(answer, candidate, blinded(record)).entry?.fixed ?? [];
  const outcome = outside(given, safe) ? 'wrong' : outside(given, expected) ? 'late' : given.length === expected.length ? 'right' : 'silent';
  const caught = outcome !== 'wrong' && answer?.verdict === 'fixed' && outside(answer.releases.map(({ version }) => version), safe);
  return { cve: candidate.cve, product: candidate.productKey, hard, trap, expected, given, outcome, caught, reason: answer?.reason ?? null };
}

/**
 * The same for an advisory. `right`: the model gave every version of the page, and what enters is among them. The
 * checks can still leave some out, that no version held as affected compares with: that is not an error of the model.
 */
function scoreOnPage({ on, gives, trap = null }, answer) {
  const said = answer?.verdict === 'fixed' ? answer.releases.map(({ version }) => version) : [];
  const { entry, problem = null } = answer ? entryFromPage(answer, on) : {};
  const given = entry?.fixed ?? [];
  const outside = (versions) => versions.some((version) => !gives.includes(version));
  const outcome = outside(given) ? 'wrong' : !outside(said) && gives.every((version) => said.includes(version)) ? 'right' : 'silent';
  return { cve: on.cve, product: on.productKey, hard: true, trap, expected: gives, given, outcome: outcome === 'silent' && gives.length === 0 ? 'right' : outcome, caught: outcome !== 'wrong' && outside(said), problem, reason: answer?.reason ?? null };
}

/**
 * Asks about each CVE of `known`, a few at a time: `{ answers, failed, stopped }`. `held`: the answers already
 * paid, by fingerprint, never asked again. `save` receives them all after each new one, so that a trial cut
 * short loses nothing. A refusal of the API, or `budget` dollars, stops the questions.
 */
export async function runTrial({ known, settings, held = [], asked, budget, prices, size = 4, save = () => {} }) {
  const answers = new Map(held.map((answer) => [answer.fingerprint, answer]));
  let [failed, stopped] = [0, null];
  const queue = known.map(questionOn).filter(Boolean)
    .map((question) => ({ question, fingerprint: fingerprintOf(question, settings) })).filter(({ fingerprint }) => !answers.has(fingerprint));
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length > 0 && !stopped) {
      if (costOf([...answers.values()], prices) >= budget) stopped = `$${budget} spent`;
      else {
        const { question, fingerprint } = queue.shift();
        try {
          const response = await asked(requestFor(question, settings));
          answers.set(fingerprint, { fingerprint, cve: question.cve, product: question.product, model: settings.model, stop_reason: response?.stop_reason ?? null, answer: answerIn(response), usage: response?.usage ?? null });
          save([...answers.values()]);
        } catch (error) {
          failed += 1;
          if (error.final) stopped = error.message;
        }
      }
    }
  }));
  return { answers, failed, stopped };
}

/** The scores of the CVEs of `known` that have an answer. One too long to be asked is `silent`, as it will be. */
export function scoresOf(known, answers, settings) {
  return known.flatMap((one) => {
    const question = questionOn(one);
    const held = question && answers.get(fingerprintOf(question, settings));
    if (question && !held) return [];
    return [{ ...scoreOf(one, held?.answer ?? null), answered: Boolean(held?.answer), usage: held?.usage ?? null }];
  });
}

/** Dollars, at the prices given per million tokens. */
export function costOf(answers, { input, output }) {
  return answers.reduce((sum, { usage }) => sum + ((usage?.input_tokens ?? 0) * input + (usage?.output_tokens ?? 0) * output) / 1e6, 0);
}
