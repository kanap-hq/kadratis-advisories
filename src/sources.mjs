// Where each product's fixes are read, and how. `products.json` says it by the field it gives:
// `repository` for the releases of one GitHub repository, `changelogs` for one changelog per branch.

import { changelogProblem, quotes, readChangelogs, readCveTable, sectionPage } from './changelog.mjs';
import { readReleases, readTagDates, readTags } from './github.mjs';
import { readMentions } from './notes.mjs';
import { namesVersion, versionOfTag } from './tags.mjs';

export { quotes };

/**
 * - `method`: the text of the feed's field;
 * - `read(product, token)`: `{ releases, tags, tagDates }`, the facts `historyOf` starts from;
 * - `mentions(notes, version)`: the CVEs a release names, `[{ cve, quote, doubt }]`;
 * - `oneLine`: whether each branch has a single line of releases;
 * - `pageProblem(product, entry)`: what the source of an entry should be and is not, or null, without the network;
 * - `problem(product)`: what is wrong with its description in `products.json`, or null.
 */
const RELEASES = {
  method: 'release_notes',
  oneLine: false,
  mentions: readMentions,
  async read(product, token) {
    const [releases, tags] = [await readReleases(product.repository, token), await readTags(product.repository)];
    const announced = new Set(releases.map(({ tag }) => tag));
    const alone = tags.filter((tag) => !announced.has(tag) && namesVersion(product, tag));
    return { releases, tags, tagDates: await readTagDates(product.repository, alone, token) };
  },
  pageProblem(product, { source_url: url, fixed }) {
    const page = `https://github.com/${product.repository}/releases/tag/`;
    if (!url.toLowerCase().startsWith(page.toLowerCase())) return `in ${product.repository}`;
    return fixed.includes(versionOfTag(product, decodeURIComponent(url.slice(page.length)))) ? null : 'the page of a fixed version';
  },
  problem: ({ repository }) => (/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repository) ? null : 'the repository is not valid'),
};

const CHANGELOGS = {
  method: 'release_notes',
  oneLine: true,
  mentions: readCveTable,
  read: (product) => readChangelogs(product),
  pageProblem: (product, { source_url: url, fixed }) => (fixed.some((version) => sectionPage(product, version) === url) ? null : 'the section of a fixed version'),
  problem: changelogProblem,
};

export const sourceOf = (product) => (product.changelogs ? CHANGELOGS : RELEASES);
