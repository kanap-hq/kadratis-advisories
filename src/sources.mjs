// Where each product's fixes are read, and how. `products.json` says it by the field it gives:
// `repository` for the releases of one GitHub repository, `changelogs` for one changelog per branch,
// `errata` for the advisories of Red Hat.

import { changelogProblem, readChangelogs, readCveTable, sectionPage } from './changelog.mjs';
import { errataProblem, heldOpen, nextBranch, readAdvisory, readErrata } from './errata.mjs';
import { readReleases, readTagDates, readTags } from './github.mjs';
import { readMentions } from './notes.mjs';
import { namesVersion, versionOfTag } from './tags.mjs';

/**
 * - `method`: the text of the feed's field;
 * - `read(product, token)`: `{ releases, tags, tagDates }`, the facts `historyOf` starts from, and `aside`,
 *   CVE → why the source itself leaves it in doubt;
 * - `mentions(notes, version, release)`: the CVEs a release names, `[{ cve, quote, doubt }]`;
 * - `oneLine`: whether each branch has a single line of releases;
 * - `nextBranch(version)`: for a source that does not say when a branch opened, the first one it cannot speak of;
 * - `heldOpen(blocks, lastFixAt)`: for a source whose CVE records give builds of packages, that no version compares
 *   with: whether they still hold a part of the product affected. Without it, the versions are compared;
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

const ERRATA = {
  method: 'security_advisory',
  oneLine: false,
  heldOpen,
  nextBranch,
  mentions: readAdvisory,
  read: (product) => readErrata(product),
  // The number of an advisory says nothing of its version: `checkAgainstReleases` compares the two, with the network.
  pageProblem: (product, { source_url: url }) => (/^https:\/\/access\.redhat\.com\/errata\/RHSA-\d{4}:\d{3,7}$/.test(url) ? null : 'an advisory of Red Hat'),
  problem: errataProblem,
};

export function sourceOf(product) {
  if (product.changelogs) return CHANGELOGS;
  return product.errata ? ERRATA : RELEASES;
}
