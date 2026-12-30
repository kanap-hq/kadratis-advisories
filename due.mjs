// Is a pass due? node due.mjs [hours]
// GitHub starts a scheduled workflow late, by hours at times, and drops some. The schedule asks far more often than the
// feed changes, and this keeps one pass every six hours: it writes due=true or due=false for the steps that follow.

import { appendFileSync } from 'node:fs';
import { readPrevious } from './src/place.mjs';

const hours = Number(process.argv[2] ?? 5.5);
if (!(hours > 0)) throw new Error('the number of hours is not valid');
const written = readPrevious()?.generated_at;
const age = written ? (Date.now() - Date.parse(written)) / 3_600_000 : Infinity;
const due = !(age < hours);
console.log(written ? `Written ${age.toFixed(1)} hours ago: ${due ? 'a pass is due' : 'nothing to do yet'}.` : 'No feed yet: a pass is due.');
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `due=${due}\n`);
