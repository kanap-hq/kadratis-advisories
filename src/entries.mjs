// Turns the release notes of one product into entries. No network, no clock: the tests drive it whole.
// Whatever leaves a doubt is set aside with its reason. A missing entry misleads nobody; a wrong one does.

import { blocksOf, isBounded, keepsOpen, leavesOpen, statusInBlock } from './cve.mjs';
import { sourceOf } from './sources.mjs';
import { PRE_RELEASE, versionOfTag } from './tags.mjs';
import { verdict } from './verdict.mjs';
import { branchIsNewer, branchOf, compareVersions, isComparable, numbersOf } from './versions.mjs';

/**
 * A branch that opens this soon after a fix may have been cut before it, without its notes saying so.
 * Measured on ten years of releases: see "Newer branches" in README.md.
 */
export const CUT_MARGIN_DAYS = 30;
const DAY = 24 * 60 * 60 * 1000;
/** The robot judges versions that exist: their branch is out by definition. */
const ALREADY_OUT = { branchReleased: '2000-01-01', generatedAt: '2000-01-02T00:00:00Z' };

/**
 * The facts about a product's releases that every CVE is checked against. `tagDates`: tag → its date,
 * for the tags without a release.
 * - `stable`: the stable releases, with their notes; `versions`: every stable version, in order;
 * - `dates`: version → when it was cut, its first pre-release included; null when a tag is undated;
 * - `opened`: branch → the earliest of those dates, or null when one is missing;
 * - `published`: stable version → when it came out;
 * - `source`: how the product is read (`sources.mjs`).
 */
export function historyOf(product, releases, tags, tagDates = new Map()) {
  const known = new Set(tags);
  const branch = (version) => branchOf(version, product.branches);
  const stable = [];
  const [dates, opened, published] = [new Map(), new Map(), new Map()];
  const earliest = (map, key, at) => {
    const held = map.get(key);
    if (held === undefined || (held !== null && (at === null || at < held))) map.set(key, at);
  };
  const add = (tag, at, releasedAt) => {
    const version = versionOfTag(product, tag);
    const coming = version ?? versionOfTag(product, tag.replace(PRE_RELEASE, ''));
    if (coming) earliest(dates, coming, at);
    if (version && known.has(tag) && releasedAt !== undefined) earliest(published, version, releasedAt);
    return version;
  };
  for (const release of releases) {
    const publishedAt = Date.parse(release.publishedAt);
    // The tag can be much older than the page that announces it.
    const version = add(release.tag, Math.min(publishedAt, Date.parse(release.taggedAt ?? release.publishedAt)), release.prerelease ? undefined : publishedAt);
    if (version && !release.prerelease && known.has(release.tag)) stable.push({ ...release, version });
  }
  const announced = new Set(releases.map(({ tag }) => tag));
  for (const tag of tags) {
    if (announced.has(tag)) continue;
    const at = Date.parse(tagDates.get(tag));
    add(tag, Number.isNaN(at) ? null : at, Number.isNaN(at) ? null : at);
  }
  for (const [version, at] of dates) earliest(opened, branch(version), at);
  const versions = [...new Set(tags.map((tag) => versionOfTag(product, tag)).filter(Boolean))].sort(compareVersions);
  return { stable, dates, opened, published, versions, branch, source: sourceOf(product) };
}

/** CVE → the stable releases that name it: `[{ version, publishedAt, url, quote, doubt }]`. */
export function mentionsOf(history) {
  const byCve = new Map();
  for (const release of history.stable) {
    for (const { cve, quote, doubt } of history.source.mentions(release.notes, release.version, release)) {
      if (!byCve.has(cve)) byCve.set(cve, []);
      // Two pages can announce one release: its images, and its packages.
      const other = byCve.get(cve).find((mention) => mention.version === release.version);
      if (other) other.doubt ??= doubt;
      else byCve.get(cve).push({ version: release.version, publishedAt: release.publishedAt, url: release.url, quote, doubt });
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

/** One CVE of one product: `{ entry, cleared }` or `{ reason }`. `cleared`: the newer branches the record settles. `record` is the CVE record, null when unpublished. */
export function entryFor({ cve, productKey, product, mentions, history, record }) {
  const doubt = doubtInNotes(mentions, history);
  if (doubt) return { reason: doubt };
  if (!record) return { reason: 'record_not_published' };
  if (record.cveMetadata?.state !== 'PUBLISHED') return { reason: 'record_rejected' };
  const named = blocksOf(record, product);
  if (named.length === 0) return { reason: 'record_names_another_product' };
  const { heldOpen } = history.source;
  if (heldOpen?.(named, mentions.map(({ publishedAt }) => publishedAt).sort().at(-1))) return { reason: 'component_still_affected' };
  const blocks = heldOpen ? named.map(() => ({ versions: [] })) : named;

  const ordered = [...mentions].sort((a, b) => compareVersions(a.version, b.version));
  if (ordered.some((mention) => overtaken(mention, history))) return { reason: 'higher_version_before_fix' };
  const fixed = ordered.map((mention) => mention.version);
  // The first release that announced the fix, the highest one when several came out together:
  // this choice does not move when another branch gets its fix later.
  const source = [...ordered].reverse().reduce((best, mention) => (mention.publishedAt < best.publishedAt ? mention : best));
  const entry = {
    cve,
    product: productKey,
    fixed,
    status: 'confirmed',
    method: history.source.method,
    source_url: source.url,
    quote: source.quote,
  };
  // Judged without `uncertain_from`: a branch in doubt never excuses a record that contradicts the notes.
  const reason = contradiction(entry, blocks, history);
  if (reason) return { reason };
  if (ordered.some((mention) => outrun(mention, blocks, history))) return { reason: 'higher_line_after_fix' };
  const { from, cleared } = uncertainFrom(ordered.at(-1), blocks, history);
  return { entry: from ? { ...entry, uncertain_from: from } : entry, cleared };
}

/**
 * Whether a higher version of the same branch was cut before this fix: 2.19.0 in May, the fix in 2.18.3
 * in June. A reader would take 2.19.0 as fixed. A single line of releases, read in order, has no such case.
 */
function overtaken({ version, publishedAt }, { dates, branch, source }) {
  if (source.oneLine) return false;
  return [...dates].some(([other, at]) => branch(other) === branch(version) && compareVersions(other, version) > 0
    && (at === null || at <= Date.parse(publishedAt)));
}

/**
 * Whether a higher line of the same branch opened so soon after this fix that it may lack it: the fix in
 * 2.18.3 on 1 June, a silent 2.19.0 on 11 June. A fix that opens its own line (24.24.0) has nothing beside it,
 * and a branch with a single line of releases hands every fix down to the next one.
 */
function outrun({ version, publishedAt }, blocks, { dates, published, branch, source }) {
  if (source.oneLine) return false;
  const line = (other) => other.split('.').slice(0, -1).join('.');
  if (numbersOf(version).at(-1) === 0) return false;
  const opened = new Map();
  for (const [other, at] of dates) {
    if (branch(other) !== branch(version) || line(other) === line(version) || compareVersions(other, version) < 0) continue;
    const held = opened.get(line(other)) ?? { at: Infinity, versions: [] };
    opened.set(line(other), { at: Math.min(held.at, at), versions: [...held.versions, other] });
  }
  return [...opened.values()].some(({ at, versions }) => at <= Date.parse(publishedAt) + CUT_MARGIN_DAYS * DAY
    && !settledByRecord(versions.filter((other) => published.has(other)), blocks, published));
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
    // The version just before the fix: a bounded record that clears it places the fix elsewhere. When the
    // fix opens its branch, that version is the last of the branch below, unless the notes fix that one too.
    const before = history.versions.filter((other) => compareVersions(other, version) < 0).at(-1);
    const [below, own] = [before && history.branch(before), history.branch(version)];
    const fixedBelow = below !== own && entry.fixed.some((other) => history.branch(other) === below);
    if (bounded && before && !fixedBelow && recordStatus(blocks, before) === null) return 'record_disagrees';
  }
  // No real release may read as fixed, or as not concerned, when the record says it is affected.
  for (const version of history.versions) {
    const read = verdict(entry, history.branch(version), version, ALREADY_OUT);
    if ((read === 'fixed' || read === 'not_concerned') && recordStatus(blocks, version) === 'affected') return 'record_disagrees';
  }
  return null;
}

/**
 * A reader takes a branch newer than the list as not concerned. This holds only when it was cut after
 * the fix, and when the record does not say otherwise. `from`: the oldest newer branch that leaves a doubt, or null. `cleared`: those the record settles.
 */
function uncertainFrom(last, blocks, history) {
  if (history.source.nextBranch) return { from: history.source.nextBranch(last.version), cleared: [] };
  const fixedAt = Date.parse(last.publishedAt);
  const [doubtful, cleared] = [[], []];
  for (const [branch, openedAt] of history.opened) {
    if (!branchIsNewer(branch, last.version)) continue;
    const inBranch = (version) => history.branch(version) === branch;
    const late = openedAt !== null && openedAt > fixedAt + CUT_MARGIN_DAYS * DAY;
    if (settledByRecord(history.versions.filter(inBranch), blocks, history.published)) cleared.push(branch);
    // However late it opened: a record that holds it affected from here on, with no fix known, is a doubt.
    else if (!late || [...history.dates.keys()].filter(inBranch).some((version) => blocks.some((block) => keepsOpen(block, version)))) doubtful.push(branch);
  }
  return { from: doubtful.sort(compareVersions)[0] ?? null, cleared };
}

/** Whether a record that bounds the versions, written after the first of `versions` came out, leaves them all unaffected. */
function settledByRecord(versions, blocks, published) {
  const releasedAt = Math.min(...versions.map((version) => published.get(version) ?? Infinity));
  return blocks.some((block) => isBounded(block) && Date.parse(block.updatedAt) > releasedAt)
    && versions.every((version) => recordStatus(blocks, version) === null && !blocks.some((block) => leavesOpen(block, version)));
}

/**
 * Why the doubt an entry carried from `from` on is over, now that `entry` starts it later or not at all.
 * Null when nothing explains it: the doubt then stays.
 */
export function whyLifted(from, entry, cleared, history) {
  if (isComparable(entry) && !branchIsNewer(from, entry.fixed.at(-1))) return 'settled_by_notes';
  // An advisory has no history of releases.
  if (!history) return null;
  if (cleared.includes(from)) return 'settled_by_record';
  return history.opened.has(from) ? null : 'branch_gone';
}
