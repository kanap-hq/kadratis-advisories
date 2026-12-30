// Tries the model of reading.json on CVEs whose answer is known: node trial.mjs [--ask [--store] | --local <server>] [size]
// Without --ask, it says what the trial would hold, and asks nothing. With it, it asks for an Anthropic key in
// the terminal, that pays up to BUDGET dollars. With --store, a trial without a wrong version ends with an offer to
// save that key as the secret of the repository: it is typed once, and written nowhere else. With --local, it asks
// the local model of reading.json instead, at the address given, http://127.0.0.1:8092 for example: no key, no cost.
// It reads GitHub with GITHUB_TOKEN, or as `gh` does. It writes nothing in the feed, whatever reading.json says. The
// answers are kept in trial.json, or trial-local.json: run again after a failure, it asks only what is missing.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { questionsOn, splitByPages } from './src/advisories.mjs';
import { readCisco, SINCE } from './src/cisco.mjs';
import { askLocal } from './src/local.mjs';
import { candidatesOf, readRecords, readSources } from './src/pass.mjs';
import { readProducts } from './src/products.mjs';
import { askClaude, checkKey, readSettings, requestFor } from './src/reading.mjs';
import { askSecret, confirm, saveSecret } from './src/secret.mjs';
import { advisoriesOf, advisoryTrapsOf, costOf, knownAnswers, openQuestions, questionOn, runTrial, scoresOf, trapsOf } from './src/trial.mjs';

/** Dollars per million tokens, read on 2026-12-29. Check them on the day of the trial. */
const PRICES = { 'claude-sonnet-5-6': { input: 2, output: 10 }, 'claude-opus-5-6': { input: 4, output: 20 } };
const BUDGET = 10;
const REPOSITORY = 'kanap-hq/kadratis-advisories';
/** How many times the questions without an answer are asked again before the end. */
const ROUNDS = 3;

const local = process.argv.includes('--local') ? process.argv[process.argv.indexOf('--local') + 1] : null;
const settings = local ? { ...readSettings(), ...readSettings().local } : readSettings();
const prices = local ? { input: 0, output: 0 } : PRICES[settings.model];
const FILE = local ? 'trial-local.json' : 'trial.json';
const token = process.env.GITHUB_TOKEN || ghToken();
const [paid, stored] = ['--ask', '--store'].map((option) => process.argv.includes(option));
const size = Number(process.argv.find((argument) => /^\d+$/.test(argument)) ?? 50);
if (!token || !prices) {
  console.error(token ? `trial.mjs does not know the price of ${settings.model}` : 'Sign in with `gh auth login`, or give GITHUB_TOKEN. Usage: node trial.mjs [--ask [--store] | --local <server>] [size]');
  process.exit(2);
}

function ghToken() {
  try {
    return execFileSync('gh', ['auth', 'token'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
}

/** A key that opens the model, checked before anything else: a bad one is known at once, not minutes later. */
async function keyThatWorks() {
  const given = process.env.ANTHROPIC_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;
  for (let left = given ? 1 : 3; ; left -= 1) {
    const key = given || await askSecret('Paste the Anthropic key, then press Enter: ');
    try {
      await checkKey(key, settings);
      return key;
    } catch (error) {
      if (left === 1) throw error;
      console.log(`${error.message}. Try again.`);
    }
  }
}

const key = paid ? await keyThatWorks().catch((error) => { console.error(error.message); process.exit(1); }) : null;
if (paid) console.log(`The key works. Model: ${settings.model}. The trial stops at $${BUDGET}.`);
const asked = local ? askLocal(local) : (request) => askClaude(request, key);
console.log('Reading GitHub, Cisco and CVE.org: two to four minutes.');

// Red Hat's advisories have a fixed form, that leaves a model nothing to interpret: they are not asked for here.
const [paged, others] = splitByPages(Object.fromEntries(Object.entries(readProducts()).filter(([, product]) => !product.errata)));
const [{ sources, failed }, found] = await Promise.all([readSources(others, token), readCisco(paged, Date.now())]);
for (const [key, why] of failed) console.log(`${key} could not be read: ${why}. The trial goes on without it.`);
const candidates = candidatesOf(sources);
const records = await readRecords(candidates.map(({ cve }) => cve));
const read = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));
const notes = knownAnswers(candidates, records, size);
const { questions } = questionsOn(found, paged);
const { known: advisories, changed } = advisoriesOf(read('trial-advisories.json'), questions);
const groups = { 'Release notes': notes, Advisories: advisories, 'Traps in release notes': trapsOf(read('trial-traps.json')), 'Traps in advisories': advisoryTrapsOf(read('trial-advisory-traps.json')) };
const known = Object.values(groups).flat();
const { open, recent } = openQuestions(candidates, records, Date.now());
const lately = questions.filter(({ page }) => Date.parse(page.publishedAt) > Date.now() - 90 * 24 * 60 * 60 * 1000).length;
console.log(`Known answers: ${Object.entries(groups).map(([name, list]) => `${name.toLowerCase()} ${list.length}`).join(', ')}. ${known.length} questions.`);
if (changed) console.log(`Advisories left out, because the vendor changed their page since the answer was read: ${changed}.`);
console.log(`Release notes left aside for their wording today: ${open}, of which ${recent} announced in the last 30 days. Advisories to read: ${questions.length} questions since ${SINCE}, of which ${lately} in the last 90 days.`);
const characters = (list) => Math.round(list.reduce((sum, one) => sum + JSON.stringify(requestFor(questionOn(one) ?? { text: '' }, settings)).length, 0) / Math.max(list.length, 1));
console.log(`Text to send, for each question on average: ${characters(notes)} characters for release notes, ${characters(questions.map((on) => ({ on })))} for advisories.`);

if (paid || local) {
  const trial = (held) => runTrial({
    known, settings, held, asked, budget: BUDGET, prices,
    save: (all) => {
      writeFileSync(FILE, `${JSON.stringify(all, null, 1)}\n`);
      if (all.length % 5 === 0) console.log(`${all.length} answers${local ? '' : `, $${costOf(all, prices).toFixed(2)}`}`);
    },
  });
  let result = await trial(existsSync(FILE) ? JSON.parse(readFileSync(FILE, 'utf8')) : []);
  for (let round = 1; round < ROUNDS && result.failed && !result.stopped; round += 1) {
    console.log(`${result.failed} without an answer: asked again.`);
    result = await trial([...result.answers.values()]);
  }
  const { answers, failed: unanswered, stopped } = result;
  if (stopped) console.log(`STOPPED: ${stopped}. Run it again to go on.`);
  if (unanswered) console.log(`Questions that failed: ${unanswered}. Run it again to ask them.`);
  const scores = Object.entries(groups).map(([name, list]) => [name, scoresOf(list, answers, settings)]);
  for (const [name, list] of scores) {
    const count = (outcome) => list.filter((score) => score.outcome === outcome).length;
    console.log(`${name}: ${count('right')} right, ${count('silent')} silent, ${count('late')} late, ${count('wrong')} WRONG, out of ${groups[name].length}. Wrong, and kept out by the checks: ${list.filter(({ caught }) => caught).length}. No answer that can be read: ${list.filter(({ answered }) => !answered).length}.`);
  }
  // Each of them is to be read by a person, with the page and the record side by side.
  const all = scores.flatMap(([, list]) => list);
  for (const { cve, product, trap, outcome, caught, expected, given, reason } of all.filter((score) => score.outcome === 'wrong' || score.caught)) {
    console.log(`  ${outcome === 'wrong' ? 'WRONG' : 'kept out'}: ${cve} ${trap ?? product}: said ${given.join(', ') || 'nothing in the end'}, known ${expected.join(', ') || 'not fixed'}. ${JSON.stringify(reason)}`);
  }
  const each = (name) => costOf(Object.fromEntries(scores)[name], prices) / Math.max(groups[name].length, 1);
  const [note, page] = [each('Release notes'), each('Advisories')];
  if (!local) console.log(`Cost of these answers, by ${settings.model}: $${costOf(all, prices).toFixed(2)}. For what waits today, once: $${(note * open + page * questions.length).toFixed(2)}. Then about $${(note * recent + page * lately / 3).toFixed(2)} a month.`);
  const wrong = all.filter(({ outcome }) => outcome === 'wrong').length;
  const whole = !stopped && !unanswered && all.length === known.length;
  console.log(wrong ? `NOT GOOD: ${wrong} wrong.` : whole ? 'GOOD: every question was asked, and no wrong version came out.' : 'NOT FINISHED: some questions have no answer yet.');
  process.exitCode = wrong || !whole ? 1 : 0;
  if (stored && process.exitCode) console.log('The key is not saved.');
  else if (stored && await confirm(`Save this key as the secret ANTHROPIC_API_KEY of ${REPOSITORY}? From then on, each pass of the Feed workflow pays its questions with it.`)) {
    await saveSecret('ANTHROPIC_API_KEY', key, REPOSITORY).then(() => console.log('Saved.'), (error) => {
      console.error(error.message);
      process.exitCode = 1;
    });
  } else if (stored) console.log('Not saved.');
}
