// Versions are lists of numbers. They compare number by number, never as text.

export const FIXED_VERSION = /^\d{1,9}(\.\d{1,9}){0,5}$/;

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
