// The weekly review of what the model read: node review.mjs
//   node review.mjs                                      lists the entries of the feed that wait for a person
//   node review.mjs accept CVE-2026-1000 grafana         writes the decision in reviews.json
//   node review.mjs refuse CVE-2026-1000 grafana
// Read the page before you accept: the quote is there for sure, what it means is yours to judge.

import { writeFileSync } from 'node:fs';
import { instant, keyOf } from './src/feed.mjs';
import { readPrevious, ROOT, writeWithdrawn } from './src/place.mjs';
import { decisionOn, READING, readReviews } from './src/reading.mjs';

const DECISIONS = { accept: 'accepted', refuse: 'refused' };
const [action, cve, product] = process.argv.slice(2);
const reviews = readReviews();
const waiting = (readPrevious()?.fixes ?? []).filter((entry) => entry.method === READING && decisionOn(entry, reviews) === null);

if (!action) {
  for (const entry of waiting) {
    console.log(`${entry.cve} ${entry.product}`);
    console.log(`  fixed in ${entry.fixed.join(', ')}${entry.uncertain_from ? `, unknown from ${entry.uncertain_from} on` : ''}`);
    console.log(`  ${entry.source_url}`);
    // The quote comes from outside: written as JSON, nothing in it reaches the terminal as a command.
    console.log(`  ${JSON.stringify(entry.quote)}`);
  }
  console.log(waiting.length ? `${waiting.length} to review.` : 'Nothing to review.');
} else {
  const entry = waiting.find((each) => keyOf(each) === `${product} ${cve}`);
  if (!Object.hasOwn(DECISIONS, action) || !entry) {
    console.error('Usage: node review.mjs [accept|refuse CVE product], for an entry that waits');
    process.exit(2);
  }
  const { fixed, uncertain_from: from, quote } = entry;
  const decision = { cve, product, fixed, uncertain_from: from, quote, decision: DECISIONS[action], reviewed_at: instant(new Date()) };
  writeFileSync(new URL('reviews.json', ROOT), writeWithdrawn([...reviews, decision]));
  console.log(`Written in reviews.json: ${cve} ${product}, ${decision.decision}. Commit it: the next pass applies it.`);
}
