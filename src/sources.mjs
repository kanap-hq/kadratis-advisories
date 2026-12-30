// Where each product's fixes are read, and how. `products.json` says it by the field it gives:
// `repository` for the releases of one GitHub repository, `changelogs` for one changelog per branch,
// `errata` for the advisories of Red Hat, `advisories` for those that a model reads.

import { changelogProblem, readChangelogs, readCveTable, sectionPage } from './changelog.mjs';
import { ciscoProblem, isCiscoPage } from './cisco.mjs';
import { errataProblem, heldOpen, readAdvisory, readErrata } from './errata.mjs';
import { READING } from './feed.mjs';
import { readReleases, readTagDates, readTags } from './github.mjs';
import { readMentions } from './notes.mjs';
import { namesVersion, versionOfTag } from './tags.mjs';
import { branchAfter } from './versions.mjs';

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
 * - `anyNumbering`: whether its versions can be in the vendor's own numbering;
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
  // Red Hat's advisories do not say when a branch opened: none that is newer than the last fix is taken as fixed.
  nextBranch: branchAfter,
  mentions: readAdvisory,
  read: (product) => readErrata(product),
  // The number of an advisory says nothing of its version: `checkAgainstReleases` compares the two, with the network.
  pageProblem: (product, { source_url: url }) => (/^https:\/\/access\.redhat\.com\/errata\/RHSA-\d{4}:\d{3,7}$/.test(url) ? null : 'an advisory of Red Hat'),
  problem: errataProblem,
};

/** `advisories.mjs` reads them, and not `read`: their pages have no releases. */
const ADVISORIES = {
  method: READING,
  anyNumbering: true,
  nextBranch: branchAfter,
  pageProblem: (product, { source_url: url }) => (isCiscoPage(url) ? null : 'an advisory of Cisco'),
  problem: ciscoProblem,
};

export function sourceOf(product) {
  if (product.advisories) return ADVISORIES;
  if (product.changelogs) return CHANGELOGS;
  return product.errata ? ERRATA : RELEASES;
}
