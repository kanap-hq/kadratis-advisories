// How a reader applies an entry to an installed version: the rules of FORMAT.md, line by line.
// The robot does not publish verdicts. It uses these rules to test its own entries.

import { branchIsNewer, compareNumbers, compareVersions, inBranch, numbersOf } from './versions.mjs';

const INSTALLED = /^v?(\d{1,9}(?:\.\d{1,9}){0,5})(.*)$/i;

/** `affected`, `fixed`, `not_concerned` or `to_confirm`. */
export function verdict(entry, branch, installed) {
  const read = INSTALLED.exec(String(installed ?? '').trim());
  const key = numbersOf(String(branch ?? ''));
  if (entry.status !== 'confirmed' || !key || !read) return 'to_confirm';
  const version = numbersOf(read[1]);
  if (!version) return 'to_confirm';
  const suffix = read[2];
  const fixed = [...entry.fixed].sort(compareVersions);
  const inThisBranch = fixed.filter((candidate) => inBranch(candidate, branch)).at(-1);
  if (inThisBranch) {
    const order = compareNumbers(version, numbersOf(inThisBranch));
    if (order < 0) return 'affected';
    if (order === 0 && suffix !== '' && !suffix.startsWith('+')) return 'to_confirm';
    return 'fixed';
  }
  if (!branchIsNewer(branch, fixed.at(-1))) return 'to_confirm';
  return reaches(key, entry.uncertain_from) ? 'to_confirm' : 'not_concerned';
}

/** Whether the branch is `from`, holds it, or is newer. Without `from`, no branch is uncertain. */
function reaches(key, from) {
  return from !== undefined && compareNumbers(key, numbersOf(from).slice(0, key.length)) >= 0;
}
