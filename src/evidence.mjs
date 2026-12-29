// What the model answers is worth the evidence it gives. Nobody reviews it by hand: this code checks each version
// against the vendor's page and the vendor's own versions. The page must say it word for word, the version must be
// one of the vendor's, and the passage must speak of this very product. One version that fails discards the answer.

import { nameKey } from './cve.mjs';
import { namesCve } from './feed.mjs';
import { doubtOf, QUOTE_LIMIT } from './notes.mjs';
import { branchOf, compareVersions, inBranch, numbersOf } from './versions.mjs';

/** Why an answer is discarded, in words, for the log. */
export const PROBLEMS = {
  quote: 'a passage that is not on the page word for word',
  version: 'a version the vendor does not have for this product',
  unlisted: 'a branch where the vendor lists no affected version of this product',
  product: 'a passage on something else than the product',
  cve: 'a passage on another vulnerability',
  numbering: 'a version that is not made of numbers and dots',
  wording: 'a passage that speaks against the fix',
  incomplete: 'a branch left without an answer, or answered twice',
};

/**
 * The reasons that only say the wording was not clear. Where the notes speak against the fix (`not_fixed`,
 * `partial`, `undone`, `fixed_elsewhere`…) or of something else (`other_component`), no model is asked for
 * another opinion.
 */
export const READABLE = new Set(['no_fix_wording', 'conditional', 'not_code', 'workaround', 'outside_the_table', 'named_twice_in_a_branch']);

/** A fix to come, or handed out on request: the version is written on the page, and nobody can install it. */
const NOT_OUT = /\bhot[- ]?fix|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? 20\d\d\b|\bQ[1-4]\b|\b20\d\d-\d\d\b|\bTBD\b|\b(?:expected|estimated|scheduled|target(?:ed)?)\b/i;
/** The last affected version, next to the fixed one in most tables: `9.24.10 and earlier`, `through 9.24.10`. */
const LAST_AFFECTED = [/(?:\bthrough|\bup to(?: and including)?|<=|≤)\s*$/i, /^[\s,*]*(?:(?:and|or) )?(?:earlier|prior|below|older|lower)\b(?! (?:to|than)\b)/i];

export const oneLine = (text) => text.replace(/\s+/g, ' ').trim();

/** The page on one line, and where its lines and its cells ended: a new line, or more than one space. */
function layoutOf(page) {
  const breaks = [];
  let text = '';
  for (const cell of page.trim().split(/\s*[\r\n]\s*|\s{2,}/)) {
    if (text) breaks.push(text.length);
    text += `${text ? ' ' : ''}${oneLine(cell)}`;
  }
  return { text, breaks };
}

/** What a page adds after a name, in the title of a table: `Acme Gateway Software Release`. */
const AFTER_NAME = new Set(['software', 'release', 'releases', 'version', 'versions']);
/**
 * A name cut short is the name of another product: `UTD on IOS XE` runs on IOS XE and is not IOS XE, `Secure Email
 * and Web Manager` is not Secure Email. What stands right before a name, and right after it.
 */
const CUT_SHORT = [/\b(?:on|in|for|with|within|inside|under)\s+(?:the\s+)?$/i, /^\s*(?:&|and\b|(?!(?:Software|Releases?|Versions?|First|Fixed|Affected|Vulnerable)\b)\p{Lu})/u];

/** A name without what a page drops or adds at will: the vendor in front, `Software` at the end. */
function bareName(text, vendors) {
  const words = nameKey(text).split(' ');
  if (words.length > 1 && vendors.has(words[0])) words.shift();
  while (words.length > 1 && AFTER_NAME.has(words.at(-1))) words.pop();
  return words.join(' ');
}

/**
 * Whether `subject`, as the page writes it, is `product`: one of its names, whole, alone or in a list. Part of a
 * name is another product: `Unified CM IM&P` is not `Unified CM`, `UTD on IOS XE` is not `IOS XE`. A list is cut
 * at its commas and at `or`, never at `and`: `Secure Email and Web Manager` is a single product.
 */
export function isProduct(subject, { name, repository, cve_names: records = [], called = [] }) {
  const vendors = new Set(records.map(([vendor]) => nameKey(vendor).split(' ')[0]));
  const names = [name, repository?.split('/')[1], ...records.map(([, each]) => each), ...called].filter(Boolean);
  const ours = new Set(names.map((each) => bareName(each, vendors)));
  return subject.split(/,\s*(?:and |or )?|\bor\b/).some((part) => ours.has(bareName(part, vendors)));
}

/** What is wrong with a release the model says fixes `cve`, or null: a key of `PROBLEMS`. */
export function problemInNotes({ version, subject, passage }, { cve, product, mentions, history }) {
  if (!history.versions.includes(version) || !history.stable.some((release) => release.version === version)) return 'version';
  const mention = mentions.find((each) => each.version === version);
  const lines = history.stable.filter((release) => release.version === version && release.url === mention?.url).flatMap(({ notes }) => notes.split(/\r\n|\n|\r/));
  const line = lines.find((each) => each.includes(passage));
  if (line === undefined || passage.length > QUOTE_LIMIT || !namesCve(passage, cve)) return 'quote';
  if (subject.trim() && !isProduct(subject, product)) return 'product';
  const doubt = doubtOf(line);
  if (doubt === 'other_component') return 'product';
  return doubt === null || READABLE.has(doubt) ? null : 'wording';
}

/**
 * The same for a version written in the text of a vendor's advisory, that can speak of several products.
 * `page`: its text, as published; `affected`: the versions of the product that the vendor's data hold as affected
 * by `cve`, and by no other; `others`: the names the page can give to the vendor's other products.
 *
 * A version that has just come out is in no list yet. Its place is known: in a branch where the vendor lists
 * affected versions of this product, and after all of them. The version of an engine, or of the product next to
 * it on the page, has no such place.
 */
export function problemInAdvisory({ version, subject, passage }, { cve, product, page, affected, others = [] }) {
  const { text, breaks } = layoutOf(page);
  const at = passage ? text.indexOf(passage) : -1;
  // Twice on the page: nothing says which of the two the model read.
  if (at < 0 || passage.length > QUOTE_LIMIT || text.includes(passage, at + 1)) return 'quote';
  const end = at + passage.length;
  const places = version ? [...passage.matchAll(new RegExp(RegExp.escape(version), 'g'))].map(({ index }) => at + index) : [];
  // The whole version: `7.4.12` is not in `7.4.12-HZ-3`, even where the passage stops before the end of it.
  const whole = places.map((place) => [text.slice(0, place), text.slice(place + version.length)]).filter(([before, after]) => !/[\w.]$/.test(before) && !/^(?:[\w(]|[.-]\w)/.test(after));
  if (whole.length === 0) return 'quote';

  const named = subject ? text.lastIndexOf(subject, end - subject.length) : -1;
  if (named < 0) return 'product';
  // The name ends with its line, or its cell: what the model copied after it is the title of another column.
  const [start, stop] = [breaks.findLast((each) => each <= named) ?? 0, breaks.find((each) => each > named) ?? text.length];
  const called = text.slice(named, Math.min(named + subject.length, stop));
  if (!isProduct(called, product) || CUT_SHORT[0].test(text.slice(start, named)) || CUT_SHORT[1].test(text.slice(named + called.length, stop))) return 'product';
  const between = ` ${nameKey(text.slice(named + subject.length, places.at(-1)))} `;
  if (others.some((other) => between.includes(` ${nameKey(other)} `))) return 'product';

  // One page can give each vulnerability its own versions. The last one it names, up to here, must be this one.
  const speaksOf = (part) => part.match(/CVE-\d{4}-\d{4,19}/g) ?? [];
  const cells = [0, ...breaks].map((from, i) => text.slice(from, breaks[i])).slice(0, breaks.filter((each) => each < end).length + 1);
  if (speaksOf(text).some((each) => each !== cve) && !speaksOf(cells.findLast((cell) => speaksOf(cell).length > 0) ?? '').includes(cve)) return 'cve';

  if (!numbersOf(version)) return 'numbering';
  const branch = branchOf(version, product.branches);
  const listed = affected.filter((other) => numbersOf(other) && inBranch(other, branch));
  if (!product.branches.includes(branch) || listed.length === 0) return 'unlisted';
  if (listed.some((other) => compareVersions(other, version) >= 0)) return 'version';

  const [aside = ''] = /^\s*\([^)]*\)/.exec(text.slice(end)) ?? [];
  const affectedHere = whole.some(([before, after]) => LAST_AFFECTED[0].test(before) || LAST_AFFECTED[1].test(after));
  return affectedHere || doubtOf(passage) || NOT_OUT.test(passage + aside) ? 'wording' : null;
}
