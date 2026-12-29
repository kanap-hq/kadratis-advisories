// Tries the model of reading.json on CVEs whose answer is known: node trial.mjs [--ask] [size]
// Without --ask, it says what the trial would hold, and asks nothing. With it, ANTHROPIC_API_KEY pays.
// Needs GITHUB_TOKEN. It writes nothing in the feed, whatever reading.json says.

import { writeFileSync } from 'node:fs';
import { candidatesOf, each, readRecords, readSources } from './src/pass.mjs';
import { readProducts } from './src/products.mjs';
import { ask, askClaude, readSettings, requestFor } from './src/reading.mjs';
import { costOf, knownAnswers, openQuestions, tryOne } from './src/trial.mjs';

/** Dollars per million tokens, claude-opus-5-6, read on 2026-12-29. Check them on the day of the trial. */
const PRICES = { input: 4, output: 20 };

const key = process.env.ANTHROPIC_API_KEY;
const token = process.env.GITHUB_TOKEN;
const paid = process.argv.includes('--ask');
const size = Number(process.argv.find((argument) => /^\d+$/.test(argument)) ?? 50);
if (!token || (paid && !key)) {
  console.error('Usage: GITHUB_TOKEN=… node trial.mjs [size], then with --ask and ANTHROPIC_API_KEY=…');
  process.exit(2);
}

const settings = readSettings();
const candidates = candidatesOf(await readSources(readProducts(), token));
const records = await readRecords(candidates.map(({ cve }) => cve));
const known = knownAnswers(candidates, records, size);
const { open, recent } = openQuestions(candidates, records, Date.now());
console.log(`Known answers: ${known.length}, of which ${known.filter(({ hard }) => hard).length} with a wording the rules leave aside.`);
console.log(`Left aside for their wording today: ${open}, of which ${recent} announced in the last 30 days.`);
const characters = known.reduce((sum, { candidate }) => sum + JSON.stringify(requestFor(ask(candidate) ?? { text: '' }, settings)).length, 0);
console.log(`Text to send: ${Math.round(characters / Math.max(known.length, 1))} characters for each CVE on average.`);

if (paid && known.length > 0) {
  const results = [];
  await each(known, 4, async (one) => results.push(await tryOne(one, settings, (request) => askClaude(request, key))));
  const count = (outcome) => results.filter((result) => result.outcome === outcome).length;
  const one = costOf(results, PRICES) / results.length;
  console.log(`${settings.model}: ${count('right')} right, ${count('silent')} silent, ${count('wrong')} WRONG, out of ${results.length}. Without an answer: ${results.filter(({ answered }) => !answered).length}.`);
  for (const { cve, product, expected, given } of results.filter(({ outcome }) => outcome === 'wrong')) {
    console.log(`  ${cve} ${product}: said ${given.join(', ')}, known ${expected.join(', ') || 'not fixed'}`);
  }
  console.log(`Cost of this trial: $${(one * results.length).toFixed(2)}. For what is left aside today, once: $${(one * open).toFixed(2)}. Then about $${(one * recent).toFixed(2)} a month.`);
  writeFileSync('trial.json', `${JSON.stringify(results, null, 1)}\n`);
}
