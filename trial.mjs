// Tries the model of reading.json on CVEs whose answer is known: node trial.mjs [--ask] [size]
// Without --ask, it says what the trial would hold, and asks nothing. With it, ANTHROPIC_API_KEY pays, up to
// BUDGET dollars. Needs GITHUB_TOKEN. It writes nothing in the feed, whatever reading.json says.
// The answers are kept in trial.json: run again after a failure, it asks only what is missing.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { candidatesOf, readRecords, readSources } from './src/pass.mjs';
import { readProducts } from './src/products.mjs';
import { ask, askClaude, readSettings, requestFor } from './src/reading.mjs';
import { costOf, knownAnswers, openQuestions, runTrial, scoresOf, trapsOf } from './src/trial.mjs';

/** Dollars per million tokens, claude-opus-5-6, read on 2026-12-29. Check them on the day of the trial. */
const PRICES = { input: 4, output: 20 };
const BUDGET = 10;
const FILE = 'trial.json';

const key = process.env.ANTHROPIC_API_KEY;
delete process.env.ANTHROPIC_API_KEY;
const token = process.env.GITHUB_TOKEN;
const paid = process.argv.includes('--ask');
const size = Number(process.argv.find((argument) => /^\d+$/.test(argument)) ?? 50);
if (!token || (paid && !key)) {
  console.error('Usage: GITHUB_TOKEN=… node trial.mjs [size], then with --ask and ANTHROPIC_API_KEY=…');
  process.exit(2);
}

const settings = readSettings();
// Red Hat's advisories have a fixed form, that leaves a model nothing to interpret: they are not asked for here.
const products = Object.fromEntries(Object.entries(readProducts()).filter(([, product]) => !product.errata));
const candidates = candidatesOf(await readSources(products, token));
const records = await readRecords(candidates.map(({ cve }) => cve));
const known = knownAnswers(candidates, records, size);
const traps = trapsOf(JSON.parse(readFileSync(new URL('trial-traps.json', import.meta.url), 'utf8')));
const { open, recent } = openQuestions(candidates, records, Date.now());
console.log(`Known answers: ${known.length}, of which ${known.filter(({ hard }) => hard).length} with a wording the rules leave aside. Traps: ${traps.length}.`);
console.log(`Left aside for their wording today: ${open}, of which ${recent} announced in the last 30 days.`);
const characters = known.reduce((sum, { candidate }) => sum + JSON.stringify(requestFor(ask(candidate) ?? { text: '' }, settings)).length, 0);
console.log(`Text to send: ${Math.round(characters / Math.max(known.length, 1))} characters for each CVE on average.`);

if (paid) {
  const { answers, failed, stopped } = await runTrial({
    known: [...known, ...traps], settings, held: existsSync(FILE) ? JSON.parse(readFileSync(FILE, 'utf8')) : [],
    asked: (request) => askClaude(request, key), budget: BUDGET, prices: PRICES,
    save: (all) => writeFileSync(FILE, `${JSON.stringify(all, null, 1)}\n`),
  });
  if (stopped) console.log(`STOPPED: ${stopped}. Run it again to go on.`);
  if (failed) console.log(`Questions that failed: ${failed}. Run it again to ask them.`);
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
  const one = costOf(real, PRICES) / Math.max(real.length, 1);
  console.log(`Cost of these answers: $${costOf([...real, ...trapped], PRICES).toFixed(2)}. For what is left aside today, once: $${(one * open).toFixed(2)}. Then about $${(one * recent).toFixed(2)} a month.`);
}
