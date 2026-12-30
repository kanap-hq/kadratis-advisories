// Versions are lists of numbers. They compare number by number, never as text. One in its vendor's own
// numbering (`15SU5`) is a text: it is kept as written, and compared by its last number alone.

export const FIXED_VERSION = /^\d{1,9}(\.\d{1,9}){0,5}$/;
/** `15SU5`, `X15.5.20`, `3.3 Patch 12`, `9.4(5a)`: a digit, and another sign than digits and dots, which are the form above. */
export const VENDOR_VERSION = /^(?=.*\d)(?=.*[^\d.])[A-Za-z0-9](?:[A-Za-z0-9 ._()+-]{0,38}[A-Za-z0-9)])?$/;

export const isVersion = (value) => typeof value === 'string' && (FIXED_VERSION.test(value) || VENDOR_VERSION.test(value));

/** Whether every version of an entry is digits and dots. To ask before reading a branch: one that is not has none. */
export const isComparable = ({ fixed, uncertain_from: from }) => [...fixed, ...(from === undefined ? [] : [from])].every((version) => FIXED_VERSION.test(version));

/** `13.2.9` → [13, 2, 9]. Null for anything but digits and dots. */
export function numbersOf(version) {
  return FIXED_VERSION.test(version) ? version.split('.').map(Number) : null;
}

/** Negative when `a` is lower, 0 when equal, positive when later. A missing number is 0. */
export function compareNumbers(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const difference = (a[i] ?? 0) - (b[i] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

export function compareVersions(a, b) {
  return compareNumbers(numbersOf(a), numbersOf(b));
}

/**
 * The order of two versions written alike: the same text once every run of digits is left out, and the same
 * numbers but the last one, which decides. `15SU4` is before `15SU5`, `3.3 Patch 4` before `3.3 Patch 12`. Null
 * for any other pair (`14SU4` and `15SU5`, `15SU4a` and `15SU5`), with a number over nine digits, and where nothing
 * says that the branch is the same: a single number (`19c` and `21c`), or two with a dot between them (`7.4` and `7.6`).
 */
export function compareLastNumber(a, b) {
  const [left, right] = [numbersInText(a), numbersInText(b)];
  if (!left || !right || left.form !== right.form) return null;
  const last = left.numbers.length - 1;
  return left.numbers.every((number, i) => i === last || number === right.numbers[i]) ? left.numbers[last] - right.numbers[last] : null;
}

/**
 * `15SU5` → `#su#` and [15, 5]. The case and repeated spaces do not count. The NVD escapes some signs (`9.16\(4\)`).
 * Null with a number over nine digits, or without enough of them before the last one to name a branch.
 */
function numbersInText(raw) {
  const text = String(raw ?? '').replaceAll('\\', '').replace(/\s+/g, ' ').trim().toLowerCase();
  const runs = text.match(/\d+/g) ?? [];
  const form = text.replace(/\d+/g, '#');
  const least = /\.#[^#]*$/.test(form) ? 3 : 2;
  return runs.length < least || runs.some((run) => run.length > 9) ? null : { form, numbers: runs.map(Number) };
}

/** Whether `version` starts with `branch`, number by number: `13.2.9` is in `13.2`, not in `13`'s neighbour `1`. */
export function inBranch(version, branch) {
  const numbers = numbersOf(version);
  const key = numbersOf(branch);
  return key.length <= numbers.length && key.every((number, i) => number === numbers[i]);
}

/** Whether `branch` is newer than the branch, of the same length, that holds `version`. */
export function branchIsNewer(branch, version) {
  const key = numbersOf(branch);
  return compareNumbers(key, numbersOf(version).slice(0, key.length)) > 0;
}

/** The key right after a branch: `13.6` after `13.5`, `30` after `29`. */
export function nextBranchKey(branch) {
  const numbers = numbersOf(branch);
  return [...numbers.slice(0, -1), numbers.at(-1) + 1].join('.');
}

/** The first branch of two numbers after the one of `version`: `4.23` after 4.22.17. */
export const branchAfter = (version) => nextBranchKey([...version.split('.'), '0'].slice(0, 2).join('.'));

/**
 * The branch of a version, cut as the catalog cuts the product: the catalog key it starts with, or,
 * for a branch the catalog does not hold yet, as many numbers as the closest key by its first number
 * (`26.1` but `29` for Docker Engine: 30.0.1 is in `30`).
 */
export function branchOf(version, keys) {
  const numbers = numbersOf(version);
  const known = keys.filter((key) => inBranch(version, key)).sort((a, b) => b.length - a.length)[0];
  if (known) return known;
  const closest = [...keys].sort((a, b) => {
    const [x, y] = [numbersOf(a), numbersOf(b)];
    return Math.abs(x[0] - numbers[0]) - Math.abs(y[0] - numbers[0]) || y.length - x.length;
  })[0];
  const depth = numbersOf(closest).length;
  return Array.from({ length: depth }, (_, i) => numbers[i] ?? 0).join('.');
}
