// Tries the model of reading.json on CVEs whose answer is known: node trial.mjs [--ask] [size]
// Without --ask, it says what the trial would hold, and asks nothing. With it, it asks for an Anthropic key in
// the terminal, that pays up to BUDGET dollars. Needs GITHUB_TOKEN. It writes nothing in the feed, whatever
// reading.json says. The answers are kept in trial.json: run again after a failure, it asks only what is missing.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { candidatesOf, readRecords, readSources } from './src/pass.mjs';
import { readProducts } from './src/products.mjs';
import { ask, askClaude, checkKey, readSettings, requestFor } from './src/reading.mjs';
import { askSecret } from './src/secret.mjs';
import { costOf, knownAnswers, openQuestions, runTrial, scoresOf, trapsOf } from './src/trial.mjs';

/** Dollars per million tokens, read on 2026-12-29. Check them on the day of the trial. */
const PRICES = { 'claude-sonnet-5-6': { input: 2, output: 10 }, 'claude-opus-5-6': { input: 4, output: 20 } };
const BUDGET = 10;
const FILE = 'trial.json';

const settings = readSettings();
const prices = PRICES[settings.model];
const token = process.env.GITHUB_TOKEN;
const paid = process.argv.includes('--ask');
const size = Number(process.argv.find((argument) => /^\d+$/.test(argument)) ?? 50);
if (!token || !prices) {
  console.error(token ? `trial.mjs does not know the price of ${settings.model}` : 'Usage: GITHUB_TOKEN=… node trial.mjs [--ask] [size]');
  process.exit(2);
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
console.log('Reading GitHub and CVE.org: two to four minutes.');

// Red Hat's advisories have a fixed form, that leaves a model nothing to interpret: they are not asked for here.
const products = Object.fromEntries(Object.entries(readProducts()).filter(([, product]) => !product.errata));
const { sources, failed } = await readSources(products, token);
for (const [key, why] of failed) console.log(`${key} could not be read: ${why}. The trial goes on without it.`);
const candidates = candidatesOf(sources);
const records = await readRecords(candidates.map(({ cve }) => cve));
const known = knownAnswers(candidates, records, size);
const traps = trapsOf(JSON.parse(readFileSync(new URL('trial-traps.json', import.meta.url), 'utf8')));
const { open, recent } = openQuestions(candidates, records, Date.now());
console.log(`Known answers: ${known.length}, of which ${known.filter(({ hard }) => hard).length} with a wording the rules leave aside. Traps: ${traps.length}.`);
console.log(`Left aside for their wording today: ${open}, of which ${recent} announced in the last 30 days.`);
const characters = known.reduce((sum, { candidate }) => sum + JSON.stringify(requestFor(ask(candidate) ?? { text: '' }, settings)).length, 0);
console.log(`Text to send: ${Math.round(characters / Math.max(known.length, 1))} characters for each CVE on average.`);

if (paid) {
  const { answers, failed: unanswered, stopped } = await runTrial({
    known: [...known, ...traps], settings, held: existsSync(FILE) ? JSON.parse(readFileSync(FILE, 'utf8')) : [],
    asked: (request) => askClaude(request, key), budget: BUDGET, prices,
    save: (all) => {
      writeFileSync(FILE, `${JSON.stringify(all, null, 1)}\n`);
      if (all.length % 5 === 0) console.log(`${all.length} answers, $${costOf(all, prices).toFixed(2)}`);
    },
  });
  if (stopped) console.log(`STOPPED: ${stopped}. Run it again to go on.`);
  if (unanswered) console.log(`Questions that failed: ${unanswered}. Run it again to ask them.`);
  const real = scoresOf(known, answers, settings);
  const trapped = scoresOf(traps, answers, settings);
  for (const [name, scores] of [['Known answers', real], ['Traps', trapped]]) {
    const count = (outcome) => scores.filter((score) => score.outcome === outcome).length;
    console.log(`${name}, ${settings.model}: ${count('right')} right, ${count('silent')} silent, ${count('late')} late, ${count('wrong')} WRONG, out of ${scores.length}. Wrong, and kept out by the checks: ${scores.filter(({ caught }) => caught).length}. No answer that can be read: ${scores.filter(({ answered }) => !answered).length}.`);
  }
  // Each of them is to be read by a person, with the notes and the record side by side.
  for (const { cve, product, trap, outcome, caught, expected, given, reason } of [...real, ...trapped].filter((score) => score.outcome === 'wrong' || score.caught)) {
    console.log(`  ${outcome === 'wrong' ? 'WRONG' : 'kept out'}: ${cve} ${trap ?? product}: said ${given.join(', ') || 'nothing in the end'}, known ${expected.join(', ') || 'not fixed'}. ${JSON.stringify(reason)}`);
  }
  const one = costOf(real, prices) / Math.max(real.length, 1);
  console.log(`Cost of these answers: $${costOf([...real, ...trapped], prices).toFixed(2)}. For what is left aside today, once: $${(one * open).toFixed(2)}. Then about $${(one * recent).toFixed(2)} a month.`);
}
