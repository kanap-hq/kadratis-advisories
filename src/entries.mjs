// Turns the release notes of one product into entries. No network, no clock: the tests drive it whole.
// Whatever leaves a doubt is set aside with its reason. A missing entry misleads nobody; a wrong one does.

import { blocksOf, isBounded, statusInBlock } from './cve.mjs';
import { readMentions } from './notes.mjs';
import { verdict } from './verdict.mjs';
import { branchIsNewer, branchOf, compareVersions } from './versions.mjs';

/**
 * A branch that opens this soon after a fix may have been cut before it, without its notes saying so.
 * Measured on ten years of releases: see "Newer branches" in README.md.
 */
export const CUT_MARGIN_DAYS = 30;
const DAY = 24 * 60 * 60 * 1000;
const PRE_RELEASE = /[-._]?(?:rc|beta|alpha|preview|pre|dev|m)[-._]?\d*(?:\.\d+)*$/i;

/** The stable version a tag names, as numbers and dots, or null. */
export function versionOfTag(product, tag) {
  const match = new RegExp(product.stable_tag).exec(tag);
  return match ? match[1].replaceAll('_', '.') : null;
}

/** The facts about a product's releases that every CVE is checked against. */
export function historyOf(product, releases, tags) {
  const known = new Set(tags);
  const branch = (version) => branchOf(version, product.branches);
  const stable = [];
  const opened = new Map();
  const open = (version, at) => {
    const key = branch(version);
    if (!opened.has(key) || at < opened.get(key)) opened.set(key, at);
  };
  for (const release of releases) {
    const version = versionOfTag(product, release.tag);
    if (version) {
      open(version, Date.parse(release.publishedAt));
      if (!release.prerelease && known.has(release.tag)) stable.push({ ...release, version });
    } else {
      const coming = versionOfTag(product, release.tag.replace(PRE_RELEASE, ''));
      if (coming) open(coming, Date.parse(release.publishedAt));
    }
  }
  // A tag without a release: the version exists and nothing dates it. Its branch, unless a dated
  // release opened it with a lower number, is of unknown age.
  const versions = [...new Set(tags.map((tag) => versionOfTag(product, tag)).filter(Boolean))].sort(compareVersions);
  for (const version of versions) if (!opened.has(branch(version))) opened.set(branch(version), null);
  return { stable, opened, versions, branch };
}

/** CVE → the stable releases that name it: `[{ version, publishedAt, url, quote, doubt }]`. */
export function mentionsOf(history) {
  const byCve = new Map();
  for (const release of history.stable) {
    for (const { cve, quote, doubt } of readMentions(release.notes, release.version)) {
      if (!byCve.has(cve)) byCve.set(cve, []);
      byCve.get(cve).push({ version: release.version, publishedAt: release.publishedAt, url: release.url, quote, doubt });
    }
  }
  return byCve;
}

/** Whether the notes alone settle `mentions`: null, or the reason to set the CVE aside. */
export function doubtInNotes(mentions, history) {
  const doubt = mentions.find((mention) => mention.doubt)?.doubt;
  if (doubt) return doubt;
  const branches = mentions.map((mention) => history.branch(mention.version));
  // Two releases of a branch claim the same fix: the first one was incomplete, or the second repeats it.
  return new Set(branches).size === branches.length ? null : 'named_twice_in_a_branch';
}

/** One CVE of one product: `{ entry }` or `{ reason }`. `record` is the CVE record, null when unpublished. */
export function entryFor({ cve, productKey, product, mentions, history, record }) {
  const doubt = doubtInNotes(mentions, history);
  if (doubt) return { reason: doubt };
  if (!record) return { reason: 'record_not_published' };
  if (record.cveMetadata?.state !== 'PUBLISHED') return { reason: 'record_rejected' };
  const blocks = blocksOf(record, product);
  if (blocks.length === 0) return { reason: 'record_names_another_product' };

  const ordered = [...mentions].sort((a, b) => compareVersions(a.version, b.version));
  const fixed = ordered.map((mention) => mention.version);
  // The first release that announced the fix, the highest one when several came out together:
  // this choice does not move when another branch gets its fix later.
  const source = [...ordered].reverse().reduce((best, mention) => (mention.publishedAt < best.publishedAt ? mention : best));
  const entry = {
    cve,
    product: productKey,
    fixed,
    status: 'confirmed',
    method: 'release_notes',
    source_url: source.url,
    quote: source.quote,
  };
  // Judged without `uncertain_from`: a branch in doubt never excuses a record that contradicts the notes.
  const reason = contradiction(entry, blocks, history);
  if (reason) return { reason };
  const uncertain = uncertainFrom(ordered.at(-1), blocks, history);
  return { entry: uncertain ? { ...entry, uncertain_from: uncertain } : entry };
}

/** What the record says of `version`: any block that says `affected` wins, then `unreadable`. */
function recordStatus(blocks, version) {
  const said = blocks.map((block) => statusInBlock(block, version));
  return said.includes('affected') ? 'affected' : said.includes('unreadable') ? 'unreadable' : null;
}

function contradiction(entry, blocks, history) {
  const bounded = blocks.some(isBounded);
  for (const version of entry.fixed) {
    if (recordStatus(blocks, version) === 'unreadable') return 'record_unreadable';
    // The release just before the fix: a bounded record that clears it places the fix elsewhere.
    const branch = history.branch(version);
    const before = history.versions.filter((other) => history.branch(other) === branch && compareVersions(other, version) < 0).at(-1);
    if (bounded && before && recordStatus(blocks, before) === null) return 'record_disagrees';
  }
  // No real release may read as fixed, or as not concerned, when the record says it is affected.
  for (const version of history.versions) {
    const read = verdict(entry, history.branch(version), version);
    if ((read === 'fixed' || read === 'not_concerned') && recordStatus(blocks, version) === 'affected') return 'record_disagrees';
  }
  return null;
}

/**
 * A reader takes a branch newer than the list as not concerned. This holds only when it was cut after
 * the fix. Returns the oldest newer branch that leaves a doubt, or null.
 */
function uncertainFrom(last, blocks, history) {
  const fixedAt = Date.parse(last.publishedAt);
  const doubtful = [];
  for (const [branch, openedAt] of history.opened) {
    if (!branchIsNewer(branch, last.version)) continue;
    if (openedAt !== null && openedAt > fixedAt + CUT_MARGIN_DAYS * DAY) continue;
    const releases = history.versions.filter((version) => history.branch(version) === branch);
    const cleared = blocks.some(isBounded) && releases.every((version) => recordStatus(blocks, version) === null);
    if (!cleared) doubtful.push(branch);
  }
  return doubtful.sort(compareVersions)[0] ?? null;
}
