// How a reader applies an entry to an installed version: the rules of FORMAT.md, line by line.
// The robot does not publish verdicts. It uses these rules to test its own entries.

import { branchIsNewer, compareLastNumber, compareNumbers, compareVersions, FIXED_VERSION, inBranch, isComparable, numbersOf } from './versions.mjs';

/** An optional `v`, one to six numbers, then a suffix. An epoch (`2:1.30.0`) or a seventh number is not readable. */
const INSTALLED = /^v?(\d{1,9}(?:\.\d{1,9}){0,5})(?![\d:]|\.\d)(.*)$/i;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * `affected`, `fixed`, `not_concerned` or `to_confirm`. `branchReleased`: when the branch first came out,
 * a day or an instant; `generatedAt`: that of the feed. Without them, no branch reads `not_concerned`. No
 * `branch`: the reader does not have it, or writes it otherwise (`9.24(x)`).
 */
export function verdict(entry, branch, installed, { branchReleased, generatedAt } = {}) {
  if (entry.status !== 'confirmed') return 'to_confirm';
  const key = numbersOf(String(branch ?? ''));
  if (!key || !isComparable(entry)) return byLastNumber(entry, String(installed ?? ''), key !== null);
  const read = INSTALLED.exec(String(installed ?? '').trim());
  if (!read) return 'to_confirm';
  const version = numbersOf(read[1]);
  if (!inBranch(read[1], branch)) return 'to_confirm';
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
  if (reaches(key, entry.uncertain_from)) return 'to_confirm';
  // A branch the robot had not seen when it wrote the feed: it can have been cut before the fix.
  const [released, written] = [branchReleased, generatedAt].map(dayOf);
  return released && written && released < written ? 'not_concerned' : 'to_confirm';
}

/**
 * Without a branch to read, or with a version in the vendor's own numbering: the last number decides between two
 * versions written alike, the later fix counts when two do, and anything else is to confirm.
 */
function byLastNumber({ fixed, uncertain_from: from }, installed, hasBranch) {
  // What follows a `+` is a build of the same release.
  const release = installed.replace(/\+[^]*$/, '');
  // From `uncertain_from` on, the robot does not know: a later number that begins alike may lack the fix.
  if (from !== undefined && [installed, release].some((text) => (compareLastNumber(text, from) ?? -1) >= 0)) return 'to_confirm';
  let decided = null;
  for (const fix of fixed) {
    const dotted = FIXED_VERSION.test(fix);
    if (dotted && hasBranch) continue;
    const order = compareLastNumber(dotted ? release : installed, fix);
    if (order !== null && (!decided || compareLastNumber(fix, decided.fix) > 0)) decided = { fix, order };
  }
  if (!decided) return 'to_confirm';
  return decided.order < 0 ? 'affected' : 'fixed';
}

/** The UTC day of a day or of an instant. Null for anything else: an incomplete date is an unknown one. */
function dayOf(date) {
  const text = String(date ?? '').trim();
  if ((!DAY.test(text) && !INSTANT.test(text)) || Number.isNaN(Date.parse(text))) return null;
  return new Date(text).toISOString().slice(0, 10);
}

/** Whether the branch is `from`, holds it, or is newer. Without `from`, no branch is uncertain. */
function reaches(key, from) {
  return from !== undefined && compareNumbers(key, numbersOf(from).slice(0, key.length)) >= 0;
}
