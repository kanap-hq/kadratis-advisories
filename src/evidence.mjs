// What the model answers is worth the evidence it gives. Nobody reviews it by hand: this code checks each version
// against the vendor's page and the vendor's own versions. The page must say it word for word, the version must be
// one of the vendor's, and the passage must speak of this very product. One version that fails discards the answer.

import { nameKey } from './cve.mjs';
import { namesCve } from './feed.mjs';
import { doubtOf, QUOTE_LIMIT } from './notes.mjs';
import { verdict } from './verdict.mjs';
import { isVersion, numbersOf } from './versions.mjs';

/** Why an answer is discarded, in words, for the log. */
export const PROBLEMS = {
  quote: 'a passage that is not on the page word for word',
  version: 'a version the vendor does not have for this product, or holds as affected',
  unlisted: 'a version that no affected version of this product compares with',
  overtaken: 'a version that readers would put before one that is affected',
  noted: 'a version with a footnote',
  lost: 'a passage, or a cell of the page, with a character that the file has lost',
  product: 'a passage on something else than the product',
  cve: 'a passage on another vulnerability',
  numbering: 'a text that is not a version',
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

/**
 * The page on one line, and where its lines and its cells ended: a new line, or more than one space. `rows`: the
 * same, table row by table row, cell by cell. Four spaces or more end a row, and a new line stays in its cell.
 */
function layoutOf(page) {
  const [breaks, rows] = [[], [[]]];
  let text = '';
  for (const [i, piece] of page.trim().split(/(\s*[\r\n]\s*|\s{2,})/).entries()) {
    if (i % 2 === 1) {
      if (/[^\S\r\n]{4,}/.test(piece)) rows.push([]);
      else if (/[\r\n]/.test(piece)) continue;
      rows.at(-1).push(null);
      continue;
    }
    if (text) breaks.push(text.length);
    const from = text.length + (text ? 1 : 0);
    text += `${text ? ' ' : ''}${oneLine(piece)}`;
    const row = rows.at(-1);
    if (row.length === 0) row.push(null);
    row[row.length - 1] ??= { from, text: '' };
    row.at(-1).text = text.slice(row.at(-1).from);
  }
  return { text, breaks, rows };
}

/** The title of a column of versions that do not hold the fix, `Affected Hot Fix Release`, and that of any column of versions. */
const AFFECTED_TITLE = /^(?:affected|vulnerable)\b(?!.*\bproducts?\b)/i;
const isTitle = ({ text }) => (/^(?:first )?fixed\b/i.test(text) || AFFECTED_TITLE.test(text)) && !/\d/.test(text.replace(/CVE-\d{4}-\d+/g, ''));

/**
 * Whether the version at `place` can stand in a column of affected versions. They are next to the fixed ones, and
 * written alike: only the title of the column tells them apart. Under such a title, a row that does not have the
 * same columns proves nothing, and counts as if it did.
 */
function isInAffectedColumn(rows, place) {
  const at = rows.findLastIndex(([first]) => first?.from <= place);
  const titles = rows.slice(0, at + 1).findLast((row) => row.some((cell) => cell.from <= place && isTitle(cell))) ?? [];
  const isAffected = titles.map((cell) => cell.from <= place && isTitle(cell) && AFFECTED_TITLE.test(cell.text));
  if (!isAffected.includes(true)) return false;
  return titles === rows[at] || titles.length !== rows[at].length || isAffected[rows[at].findLastIndex(({ from }) => from <= place)];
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

/** The words taken from an advisory, for the version and for the product: a row or a sentence, never a paragraph. */
export const WORDS_LIMIT = 200;
/** A mark that sends to a footnote, right after a version: `15.5.5-014*`, `3.4 Patch 7 [2]`. */
const NOTED = /^\s?(?:[*†‡§]|\[\w{1,2}\])/;
/** Stands for the characters that did not reach us. Near a version, it can be `≤` or `†` as well as a quotation mark. */
export const LOST = '\ufffd';
/** What leaves one version out of an answer, and not the whole of it: nothing says that the model misread. */
export const LEFT_ALONE = new Set(['unlisted', 'overtaken', 'noted', 'lost']);

/**
 * What readers would say of `installed`, were `version` the only fix: with the branch of their catalog, two numbers
 * as Cisco cuts them, and without it.
 */
const readingsOf = (version, installed) => [null, ...(numbersOf(version)?.length > 1 ? [version.split('.').slice(0, 2).join('.')] : [])]
  .map((branch) => verdict({ status: 'confirmed', fixed: [version] }, branch, installed));

/**
 * The same for a version written in the text of a vendor's advisory, that can speak of several products.
 * `page`: `sections`, its text as published, part by part; `affected`: the versions of the product that the vendor
 * holds as affected by `cve`; `others`: the names the page can give to the vendor's other products.
 *
 * A version that has just come out is in no list yet, and the numbers of some vendors follow no order that every
 * reader knows. What the vendor holds as affected tells whether this one can be published: read as FORMAT.md says,
 * one of these versions must be `affected`, and none can be `fixed`. The version of an engine, or of the product
 * next to it on the page, compares with none of them.
 */
export function problemInAdvisory(release, page) {
  return readInAdvisory(release, page).problem ?? null;
}

/** `{ problem }`, or the passages to quote: `{ section, name, row }`, each with the place where it starts, `at`. */
export function readInAdvisory({ version, subject, passage }, { cve, product, sections, affected, others = [] }) {
  const layouts = sections.map(layoutOf);
  const section = passage ? layouts.findIndex(({ text }) => text.includes(passage)) : -1;
  if (section < 0 || Math.max(passage.length, subject.length) > WORDS_LIMIT) return { problem: 'quote' };
  const { text, breaks, rows } = layouts[section];
  const at = text.indexOf(passage);
  // Twice on the page: nothing says which of the two the model read.
  if (text.includes(passage, at + 1) || layouts.some((other, i) => i > section && other.text.includes(passage))) return { problem: 'quote' };
  const end = at + passage.length;
  const places = version ? [...passage.matchAll(new RegExp(RegExp.escape(version), 'g'))].map(({ index }) => at + index) : [];
  // The whole version: `7.4.12` is not in `7.4.12-HZ-3`, even where the passage stops before the end of it.
  const whole = places.filter((place) => !/[\w.]$/.test(text.slice(0, place)) && !/^(?:[\w(]|[.-]\w)/.test(text.slice(place + version.length)));
  if (whole.length === 0) return { problem: 'quote' };

  const pointed = subject ? text.lastIndexOf(subject, end - subject.length) : -1;
  if (pointed < 0) return { problem: 'product' };
  // The name ends with its line, or its cell: what the model copied after it is the title of another column.
  const cellAt = (place) => [breaks.findLast((each) => each <= place) ?? 0, breaks.find((each) => each > place) ?? text.length];
  const nameAt = (place, length) => {
    const [start, stop] = cellAt(place);
    const called = text.slice(place, Math.min(place + length, stop));
    return isProduct(called, product) && !CUT_SHORT[0].test(text.slice(start, place)) && !CUT_SHORT[1].test(text.slice(place + called.length, stop)) ? { at: place, text: called } : null;
  };
  // The model can point at the title above, `Switches of the 9000 series`: the title of the table, a whole cell between
  // it and the row, then says the product.
  const name = nameAt(pointed, subject.length) ?? breaks.filter((each) => each > pointed && each < at).map((each) => nameAt(each, Infinity)).findLast(Boolean);
  if (!name) return { problem: 'product' };
  const between = ` ${nameKey(text.slice(name.at + name.text.length, places.at(-1)))} `;
  if (others.some((other) => between.includes(` ${nameKey(other)} `))) return { problem: 'product' };
  if (!speaksOf(cve, { text, breaks, at, end, places: whole })) return { problem: 'cve' };

  const around = whole.map((place) => [text.slice(0, place), text.slice(place + version.length)]);
  const [aside = ''] = /^\s*\([^)]*\)/.exec(text.slice(end)) ?? [];
  const affectedHere = around.some(([before, after]) => LAST_AFFECTED[0].test(before) || LAST_AFFECTED[1].test(after));
  if (!isVersion(version)) return { problem: 'numbering' };
  if (affected.some((other) => nameKey(other) === nameKey(version)) || whole.some((place) => isInAffectedColumn(rows, place))) return { problem: 'version' };
  if (affectedHere || doubtOf(passage) || NOT_OUT.test(passage + aside)) return { problem: 'wording' };
  const said = new Set(affected.flatMap((other) => readingsOf(version, other)));
  if (said.has('fixed')) return { problem: 'overtaken' };
  if (!said.has('affected')) return { problem: 'unlisted' };
  // In its cell: the footnote itself can start right below, `3.5 Patch 4`, then `*The last one supported`.
  if (whole.some((place) => NOTED.test(text.slice(place + version.length, breaks.find((each) => each > place) ?? text.length)))) return { problem: 'noted' };
  if ([passage, name.text, aside, ...whole.map((place) => text.slice(...cellAt(place)))].some((words) => words.includes(LOST))) return { problem: 'lost' };
  return { section, name: { at: name.at, text: name.text.trim() }, row: { at, text: passage } };
}

/**
 * Whether the row speaks of `cve`. One page can give each vulnerability its own versions: under its number, or in
 * its own column. A part of the page that names no CVE speaks of all those of the page.
 */
function speaksOf(cve, { text, breaks, at, end, places }) {
  const cells = [0, ...breaks].map((from, i) => ({ from, text: text.slice(from, breaks[i] ?? text.length) }));
  const cvesOf = (cell) => cell.text.match(/CVE-\d{4}-\d{4,19}/g) ?? [];
  if (!cells.some((cell) => cvesOf(cell).some((each) => each !== cve))) return true;
  const before = cells.filter(({ from }) => from < end);
  const last = before.findLastIndex((cell) => cvesOf(cell).length > 0);
  if (last < 0) return false;
  // The titles of the columns: they name CVEs, and no version stands in them, or between them.
  const titles = [before[last]];
  for (let i = last - 1; i >= 0 && !/\d/.test(before[i].text.replace(/CVE-\d{4}-\d+/g, '')); i -= 1) if (cvesOf(before[i]).length > 0) titles.unshift(before[i]);
  if (titles.length === 1) return cvesOf(titles[0]).includes(cve);
  // One column each: the first cell of the row is the branch, and the version stands under the title of its CVE.
  const row = cells.filter(({ from, text: cell }) => from + cell.length > at && from < end);
  if (row.length !== titles.length + 1) return false;
  const columns = places.map((place) => row.findLastIndex(({ from }) => from <= place));
  return columns.some((column) => column > 0 && cvesOf(titles[column - 1]).includes(cve));
}
