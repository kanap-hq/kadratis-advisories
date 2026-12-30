// A source that cannot be read stops nobody else. Its published entries stay, and `feed/sources.json` says since when.
//
// They stay with one precaution. A reader takes a branch newer than the last fix as not concerned when it came out
// before the day of the file, and counts on the robot to have looked at it. Nobody looks at a source that fails: from
// the first branch nobody has seen, the entry then carries `uncertain_from`, until the source answers again.

import { existsSync, readFileSync } from 'node:fs';
import { sourceOf } from './sources.mjs';
import { branchOf, compareVersions, nextBranchKey } from './versions.mjs';

/** The sources that failed at the last pass: `[{ product, since, why, doubts }]`. `doubts`: CVE → the `uncertain_from` it had, or null. */
export const readFailing = (file) => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : []);

/** Why a source failed, for the log. An error of the platform can quote the page: only its kind is kept. */
export function whyOf(error) {
  if (error?.constructor === Error) return error.message.slice(0, 200);
  if (error?.message === 'fetch failed') return 'no answer';
  return { TimeoutError: 'no answer in time', SyntaxError: 'an answer that cannot be read' }[error?.name] ?? String(error?.name ?? 'unknown');
}

/** The feed in place, without the precautions of the last pass: what a new reading is compared with. */
export function withoutPrecautions(previous, failing) {
  if (!previous) return null;
  const doubts = new Map(failing.map(({ product, doubts: before }) => [product, before]));
  return { ...previous, fixes: previous.fixes.map((entry) => {
    const before = doubts.get(entry.product);
    if (!before || !Object.hasOwn(before, entry.cve)) return entry;
    const { uncertain_from: added, ...rest } = entry;
    return before[entry.cve] === null ? rest : { ...rest, uncertain_from: before[entry.cve] };
  }) };
}

/**
 * What stays of the sources that failed: `{ entries, failing }`. `previous`: the feed in place, without the
 * precautions of the last pass; `failed`: product key → why; `before`: the sources that already failed then.
 */
export function hold({ previous, failed, before, products, now }) {
  const failing = [...failed].sort(([a], [b]) => (a < b ? -1 : 1)).map(([product, why]) => ({ product, since: before.find((each) => each.product === product)?.since ?? now, why, doubts: {} }));
  const entries = (previous?.fixes ?? []).filter(({ product }) => failed.has(product)).map((entry) => {
    const from = firstUnseen(entry, products[entry.product]);
    if (!from || (entry.uncertain_from && compareVersions(entry.uncertain_from, from) <= 0)) return entry;
    failing.find(({ product }) => product === entry.product).doubts[entry.cve] = entry.uncertain_from ?? null;
    return { ...entry, uncertain_from: from };
  });
  return { entries, failing };
}

/**
 * The first branch that nobody can have seen: the one after the newest of `products.json` and of the last fix. Null
 * for a source whose entries always carry a doubt on the newer branches.
 */
function firstUnseen({ fixed }, product) {
  if (sourceOf(product).nextBranch) return null;
  const newest = [branchOf(fixed.at(-1), product.branches), ...product.branches].sort(compareVersions).at(-1);
  return nextBranchKey(newest);
}
