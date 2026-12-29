// Reads a vendor that keeps one changelog per branch, each in its own repository: Amazon Corretto.
// Every release is a section that names its version, its date, and the CVEs it addresses in a table.
// The form is fixed, so it is read strictly: anything else about a CVE leaves a doubt.

import { withRetries } from './github.mjs';
import { doubtOf } from './notes.mjs';
import { compareVersions, numbersOf } from './versions.mjs';

/** How many branches past the newest one listed are looked for: a new one must not wait for `products.json`. */
const AHEAD = 3;
/** Between two passages of one page, when the version and the CVE do not stand on the same line. */
export const ELISION = ' […] ';

/** `## Corretto version: 21.0.13.0.10`. In 2019 and 2020: `## July 2020 critical patch update: Corretto version 11.0.8.10.1`. */
const HEADING = /^#{1,3} (?:[A-Z][a-z]+ 20\d{2} critical patch update: )?(?:Corretto version:? )?(\d{1,9}(?:\.\d{1,9}){3,4})(?:: Amazon Corretto \d+)?[ \t]*$/;
const RELEASE_DATE = /^[ \t]*Release Date: ([A-Z][a-z]+ \d{1,2}, 20\d{2}|\d{2}-\d{2}-20\d{2})[ \t]*$/m;
const ADDRESSED = /^[ \t]*The following CVEs? (?:are|is) addressed in (\d{1,9}(?:\.\d{1,9}){3,4}):?[ \t]*$/;
const HEADER = /^[ \t]*\|[ \t]*CVE[ \t]*\|[ \t]*CVSS[ \t]*\|[ \t]*Component[ \t]*\|?[ \t]*$/;
const RULE = /^[ \t]*\|(?:[ \t]*:?-+:?[ \t]*\|)+[ \t]*$/;
const ROW = /^[ \t]*\|[ \t]*(CVE-\d{4}-\d{4,19})[ \t]*\|[ \t]*\d{1,2}(?:\.\d)?[ \t]*\|[ \t]*[A-Za-z][\w./:, ()-]{0,80}\|?[ \t]*$/;
const CVE = /\bCVE-\d{4}-\d{4,19}(?!\d)/g;

const repositoryOf = (product, branch) => product.changelogs.repository.replace('{branch}', branch);

/** The address of the section that announces `version`. */
export function sectionPage(product, version) {
  const [branch] = version.split('.');
  return `https://github.com/${repositoryOf(product, branch)}/blob/${product.changelogs.ref}/${product.changelogs.file}#corretto-version-${version.replaceAll('.', '')}`;
}

/**
 * Every changelog of `product`, as releases: `{ releases, tags }`, the shape GitHub's releases have.
 * A listed branch must answer. The next ones are read as soon as they hold a release.
 */
export async function readChangelogs(product, fetchText = readText) {
  const newest = Math.max(...product.branches.map(Number));
  const next = Array.from({ length: AHEAD }, (_, i) => String(newest + 1 + i));
  const sections = await Promise.all([...product.branches, ...next].map(async (branch) => {
    const { ref, file } = product.changelogs;
    const text = await fetchText(`https://raw.githubusercontent.com/${repositoryOf(product, branch)}/${ref}/${file}`);
    const listed = product.branches.includes(branch);
    if (text === null && listed) throw new Error(`${repositoryOf(product, branch)}: no changelog`);
    // A repository opened for a version still to come holds a title and nothing else.
    const read = sectionsOf(text ?? '', product, branch);
    if (listed && read.length === 0) throw new Error(`${repositoryOf(product, branch)}: no release read in the changelog`);
    return read;
  }));
  const releases = sections.flat();
  return { releases, tags: releases.map(({ tag }) => tag) };
}

async function readText(url) {
  return withRetries(async () => {
    const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error(`A changelog answered ${response.status}`);
    return response.text();
  });
}

/**
 * The releases of one changelog, newest first. Throws when the newest title is not one this code reads, or
 * when versions and dates do not go down together: the form changed, or a branch has two lines of releases.
 */
export function sectionsOf(text, product, branch) {
  const lines = text.split(/\r\n|\n|\r/);
  // One title in 200 lacks a `#`: it would hide its release in the one above it.
  const starts = lines.flatMap((line, index) => (/^## /.test(line) || HEADING.test(line) ? [index] : []));
  const name = repositoryOf(product, branch);
  const sections = starts.map((start, i) => {
    const notes = lines.slice(start, starts[i + 1] ?? lines.length).join('\n');
    const version = HEADING.exec(lines[start])?.[1] ?? null;
    if (version && version.split('.')[0] !== branch) throw new Error(`${name}: a version of another branch`);
    return { version, notes, at: dateOf(RELEASE_DATE.exec(notes)?.[1]) };
  });
  if (sections.length === 0) return [];
  if (!sections[0].version || !sections[0].at) throw new Error(`${name}: the newest section is not written as expected`);
  // The first years have titles of all kinds, and no table of CVEs. One that named a CVE would be lost silently.
  if (sections.some(({ version, notes }) => !version && notes.split('\n').some((line) => ADDRESSED.test(line)))) throw new Error(`${name}: a section names CVEs under a title that cannot be read`);
  const read = sections.filter(({ version }) => version);
  // A section without a date lies between its neighbours. Each end is used where it is the prudent one: the
  // fix is dated as late as it can be, and the opening of its branch as early.
  read.forEach((section, i) => { section.latest = section.at ?? read[i - 1].latest; });
  read.forEach((section, i) => { section.earliest = section.at ?? read.slice(i + 1).find(({ at }) => at)?.at ?? '2000-01-01T00:00:00Z'; });
  read.forEach(({ version, latest }, i) => {
    if (i > 0 && (compareVersions(version, read[i - 1].version) >= 0 || latest > read[i - 1].latest)) throw new Error(`${name}: ${version} is out of order`);
  });
  return read.map(({ version, notes, latest, earliest }) => ({ tag: version, prerelease: false, publishedAt: latest, taggedAt: earliest, url: sectionPage(product, version), notes }));
}

/** `October 20, 2026`, `Oct 20, 2026` or `10-20-2026` → an instant at midnight UTC. Null for a day that does not exist. */
function dateOf(text) {
  if (!text) return null;
  const [, month, day, year] = /^(\d{2})-(\d{2})-(\d{4})$/.exec(text) ?? /^([A-Z][a-z]+) (\d{1,2}), (\d{4})$/.exec(text);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const index = /^\d/.test(month) ? Number(month) - 1 : months.indexOf(month.slice(0, 3));
  const date = new Date(Date.UTC(Number(year), index, Number(day)));
  return index >= 0 && date.getUTCMonth() === index && date.getUTCDate() === Number(day) ? date.toISOString().replace('.000', '') : null;
}

/**
 * The CVEs a section names: `[{ cve, quote, doubt }]`, one per CVE. `doubt` is null for a row of the
 * table that follows "The following CVEs are addressed in <this version>".
 */
export function readCveTable(notes, version) {
  const written = notes.split('\n');
  // What a comment holds is not shown to anybody.
  const lines = notes.replace(/<!--[^]*?(?:-->|$)/g, (comment) => comment.replace(/[^\n]/g, ' ')).split('\n');
  const mentions = new Map();
  // A CVE can have two rows, one per component. A doubt on either one wins.
  const add = (cve, quote, doubt) => {
    const held = mentions.get(cve);
    if (!held) mentions.set(cve, { cve, quote, doubt });
    else held.doubt ??= doubt;
  };
  let sentence = null;
  let table = null;
  lines.forEach((line, index) => {
    const addressed = ADDRESSED.exec(line);
    if (addressed) {
      sentence = { text: written[index].trim(), version: addressed[1] };
      table = null;
      return;
    }
    if (table === null && sentence && HEADER.test(line)) table = 'header';
    else if (table === 'header') table = RULE.test(line) ? 'rows' : null;
    else if (table === 'rows' ? !line.trim() : line.trim()) sentence = table = null;
    const [row, cve] = ROW.exec(line) ?? [];
    if (row !== undefined && table === 'rows') {
      const doubt = doubtOf(written[index]) ?? (sentence.version === version ? null : 'fixed_elsewhere');
      add(cve, sentence.text + ELISION + written[index].trim(), doubt);
      return;
    }
    for (const other of new Set(line.match(CVE) ?? [])) add(other, written[index].trim(), 'outside_the_table');
  });
  return [...mentions.values()];
}

/** Whether `quote` is in `notes` word for word: each of its passages, in the order of the page. */
export function quotes(notes, quote) {
  let from = 0;
  return quote.split(ELISION).every((passage) => {
    const at = passage ? notes.indexOf(passage, from) : -1;
    from = at + passage.length;
    return at >= 0;
  });
}

/** What is wrong with the description of the changelogs in `products.json`, or null. */
export function changelogProblem({ changelogs, branches }) {
  if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]*\{branch\}$/.test(changelogs.repository)) return 'the repository of the changelogs is not valid';
  if (!/^[a-z]+$/.test(changelogs.ref) || !/^[A-Z]+\.md$/.test(changelogs.file)) return 'the file of the changelogs is not valid';
  return branches.every((branch) => numbersOf(branch)?.length === 1) ? null : 'a changelog covers one number, and a branch has several';
}
