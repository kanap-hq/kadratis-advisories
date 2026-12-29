// Reads the public CVE record: does it name the product, and does it agree with the entry?

import { withRetries } from './github.mjs';
import { compareNumbers, numbersOf } from './versions.mjs';

const RECORDS = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves';

/** The record of `cve`, or null when CVE.org does not publish it yet. */
export async function readRecord(cve) {
  const [, year, number] = /^CVE-(\d{4})-(\d{4,19})$/.exec(cve);
  return withRetries(async () => {
    const response = await fetch(`${RECORDS}/${year}/${number.slice(0, -3)}xxx/${cve}.json`, { signal: AbortSignal.timeout(30_000) });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error(`CVE.org records answered ${response.status}`);
    const record = await response.json();
    if (record?.cveMetadata?.cveId !== cve) throw new Error('CVE.org answered with another record');
    return record;
  });
}

export const nameKey = (text) => String(text ?? '').normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

/**
 * The blocks of the record that describe `product`: by name, by CPE, or by source repository.
 * A name of `other_numbering` is the product under a vendor's own version numbers (Red Hat's builds
 * of Keycloak): it says the CVE is about the product, and its versions are left out.
 */
export function blocksOf(record, product) {
  const keys = (names) => new Set((names ?? []).map(([vendor, name]) => `${nameKey(vendor)}|${nameKey(name)}`));
  const names = keys(product.cve_names);
  const otherNumbering = keys(product.other_numbering);
  const repository = product.repository?.toLowerCase();
  const containers = [record.containers?.cna, ...(record.containers?.adp ?? [])].filter(Boolean);
  // `updatedAt` is the date of the part that speaks: another party can touch the record much later.
  const blocks = containers.flatMap((container) => (container.affected ?? []).map((block) => ({ ...block, updatedAt: container.providerMetadata?.dateUpdated })));
  const named = blocks.filter((block) => {
    if (names.has(`${nameKey(block.vendor)}|${nameKey(block.product)}`)) return true;
    if ((block.cpes ?? []).some((cpe) => product.cpe_products.includes(cpeProduct(cpe)))) return true;
    if (`${block.vendor}/${block.product}`.toLowerCase() === repository) return true;
    // A record of a Go or npm module can carry the repository instead of a vendor and a product.
    const sources = [block.repo, block.collectionURL, `${block.collectionURL}/${block.packageName}`];
    return sources.some((source) => String(source ?? '').toLowerCase().replace(/\/$|\.git$/, '') === `https://github.com/${repository}`);
  });
  if (named.length > 0) return named;
  return blocks
    .filter((block) => otherNumbering.has(`${nameKey(block.vendor)}|${nameKey(block.product)}`))
    .map(() => ({ versions: [] }));
}

function cpeProduct(cpe) {
  const text = String(cpe).toLowerCase();
  const parts = (text.startsWith('cpe:2.3:') ? text.slice(8) : text.replace(/^cpe:\//, '')).split(':');
  return parts.slice(0, 3).join(':');
}

/** `v13.2.9` → [13, 2, 9]. A suffix is dropped (`11.6.0+security-01`, `5.2.27.RELEASE`). Null when unreadable. */
function readNumbers(text) {
  const match = /^v?\s*(\d{1,9}(?:\.\d{1,9}){0,5})(?:(?:\+|-(?=[A-Za-z]))[0-9A-Za-z.+-]+|\.(?:RELEASE|Final|GA)|\.\*)?$/i.exec(String(text).trim());
  return match ? numbersOf(match[1]) : null;
}
const hasSuffix = (text) => /\+|-(?=[A-Za-z])/.test(String(text));
const OPEN = new Set(['', '0', '*', '-', 'n/a', 'unspecified', 'unknown', 'all', 'all versions']);
const isOpen = (text) => text == null || OPEN.has(String(text).trim().toLowerCase());

/**
 * What a block says of `version`, when it says something: `affected`, `unaffected`, or null.
 * `unreadable` when the block holds a bound that cannot be compared. A range without an upper bound
 * says nothing: it is precisely the case this feed exists for.
 */
export function statusInBlock(block, version) {
  const numbers = numbersOf(version);
  const listed = block.versions ?? [];
  let status = null;
  let unreadable = false;
  for (const item of listed) {
    const ranges = rangesOf(item);
    if (!ranges) { unreadable = true; continue; }
    for (const range of ranges) {
      if (!range.test(numbers)) continue;
      const said = lastChange(item, numbers) ?? item.status;
      if (said === 'affected') status = 'affected';
      else if (said === 'unaffected') status ??= 'unaffected';
    }
  }
  if (status) return status;
  if (unreadable) return 'unreadable';
  // Versions listed as unaffected on a product affected by default: the others are affected.
  if (block.defaultStatus === 'affected' && listed.length > 0 && listed.every((item) => item.status === 'unaffected')) return 'affected';
  return null;
}

function lastChange(item, numbers) {
  let status = null;
  for (const change of item.changes ?? []) {
    const at = readNumbers(change.at);
    if (at && compareNumbers(numbers, at) >= 0) status = change.status;
  }
  return status;
}

/** Whether the block bounds the versions it speaks of. Isolated versions are not a bound. */
export function isBounded(block) {
  return (block.versions ?? []).some((item) => !isOpen(item.lessThan) || !isOpen(item.lessThanOrEqual)
    || (item.changes ?? []).length > 0 || /<|\d\s*(?:-|–|to|through)\s*v?\d+\./i.test(String(item.version ?? '')));
}

/** Whether the block fails to clear `version`: `keepsOpen`, or a default status that says it does not know. */
export function leavesOpen(block, version) {
  return keepsOpen(block, version) || (block.defaultStatus === 'unknown' && statusInBlock(block, version) !== 'unaffected');
}

/**
 * Whether the block may still mean that `version` is affected, though no bounded range holds it: an open
 * range that starts below, a whole branch named alone (`2.1`), or `affected` as its default status.
 */
export function keepsOpen(block, version) {
  if (statusInBlock(block, version) === 'unaffected') return false;
  if (block.defaultStatus === 'affected') return true;
  const numbers = numbersOf(version);
  return (block.versions ?? []).some((item) => {
    if (item.status === 'unaffected') return false;
    const start = readNumbers(String(item.version ?? '').replace(/^\s*>=?\s*/, ''));
    if (rangesOf(item)?.length === 0) return !start || compareNumbers(numbers, start) >= 0;
    return item.lessThan == null && item.lessThanOrEqual == null && start !== null && start.every((number, i) => number === numbers[i]);
  });
}

/** The ranges an item of the record describes. Empty when it has no upper bound, null when unreadable. */
function rangesOf(item) {
  const upper = isOpen(item.lessThan) ? item.lessThanOrEqual : item.lessThan;
  if (!isOpen(upper)) {
    // Numbers cannot place a suffix (`< 11.6.0+security-01`): 11.6.0 itself then stays affected.
    const inclusive = isOpen(item.lessThan) || hasSuffix(upper);
    const end = readNumbers(upper);
    const wildcard = /\.\*$/.test(String(upper));
    const start = isOpen(item.version) ? [0] : readNumbers(item.version);
    if (!end || !start) return null;
    return [{ test: (n) => compareNumbers(n, start) >= 0 && below(n, end, inclusive, wildcard) }];
  }
  if (isOpen(item.version)) return [];
  if ((item.changes ?? []).length > 0) {
    const start = readNumbers(item.version);
    return start && item.changes.every((change) => readNumbers(change.at)) ? [{ test: (n) => compareNumbers(n, start) >= 0 }] : null;
  }
  // `*` as an upper bound: everything from here on, with no fix known.
  if (item.lessThan != null || item.lessThanOrEqual != null) return [];
  const exact = readNumbers(item.version);
  if (exact) return [{ test: (n) => compareNumbers(n, exact) === 0 }];
  return expression(String(item.version));
}

function below(numbers, end, inclusive, wildcard) {
  if (wildcard) return compareNumbers(numbers.slice(0, end.length), end) <= 0;
  const order = compareNumbers(numbers, end);
  return inclusive ? order <= 0 : order < 0;
}

/** `>= 1.14.0, < 1.14.18`, `< 2.1`, `8.4.0-8.4.12`, `8.4.0 to 8.4.12`. Null for any other text. */
function expression(text) {
  const span = /^v?([\d.]+)\s*(?:-|–|to|through)\s*v?([\d.]+)$/i.exec(text.trim());
  if (span) {
    const [start, end] = [readNumbers(span[1]), readNumbers(span[2])];
    return start && end ? [{ test: (n) => compareNumbers(n, start) >= 0 && compareNumbers(n, end) <= 0 }] : null;
  }
  const tests = [];
  let bounded = false;
  for (const part of text.split(',')) {
    const match = /^\s*(>=|<=|>|<|=)\s*(\S+)\s*$/.exec(part);
    const bound = match && readNumbers(match[2]);
    if (!bound) return null;
    if (match[1] !== '>=' && match[1] !== '>') bounded = true;
    tests.push((n) => {
      const order = compareNumbers(n, bound);
      return { '>=': order >= 0, '<=': order <= 0, '>': order > 0, '<': order < 0, '=': order === 0 }[match[1]];
    });
  }
  return bounded ? [{ test: (n) => tests.every((test) => test(n)) }] : [];
}
