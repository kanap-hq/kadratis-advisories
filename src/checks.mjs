// The last look before publication. Any failure throws: the previous file then stays in place.

import { keyOf, namesCve } from './feed.mjs';
import { REASONS } from './merge.mjs';
import { historyOf, versionOfTag } from './entries.mjs';

/** Below these counts a change is ordinary: one vendor's security release can bring forty CVEs. */
export const USUAL = { added: 150, removed: 40, share: 0.2 };

/** Every version exists at the vendor, and the quote is in the vendor's own notes, word for word. */
export function checkAgainstReleases(fixes, sources) {
  for (const entry of fixes) {
    const { product, releases, tags } = sources.get(entry.product) ?? {};
    if (!product) throw new Error(`${keyOf(entry)}: the product was not read`);
    const known = new Set(tags);
    const stable = releases.filter((release) => !release.prerelease && known.has(release.tag));
    for (const version of entry.fixed) {
      const release = stable.find((candidate) => versionOfTag(product, candidate.tag) === version);
      if (!release) throw new Error(`${keyOf(entry)}: ${version} is not a release of the vendor`);
      if (!namesCve(release.notes, entry.cve)) throw new Error(`${keyOf(entry)}: the notes of ${version} do not name the CVE`);
    }
    // The doubt bears on a branch the vendor opened, cut as the catalog cuts it.
    if (entry.uncertain_from !== undefined && !historyOf(product, releases, tags).opened.has(entry.uncertain_from)) throw new Error(`${keyOf(entry)}: ${entry.uncertain_from} is not a branch of the vendor`);
    const quoted = stable.find((candidate) => candidate.url === entry.source_url);
    if (!quoted || !entry.fixed.includes(versionOfTag(product, quoted.tag))) throw new Error(`${keyOf(entry)}: the source is not the page of a fixed version`);
    if (!quoted.notes.includes(entry.quote)) throw new Error(`${keyOf(entry)}: the quote is not in the notes`);
  }
}

/** Nothing leaves without its reason, and `added_at` never moves. */
export function checkContinuity(previous, next, withdrawn) {
  if (!previous) return;
  if (Date.parse(next.generated_at) <= Date.parse(previous.generated_at)) throw new Error('The new feed is not later than the previous one');
  const after = new Map(next.fixes.map((entry) => [keyOf(entry), entry]));
  const explained = new Set(withdrawn
    .filter((item) => item.withdrawn_at === next.generated_at && Object.hasOwn(REASONS, item.reason))
    .flatMap((item) => item.fixed.map((version) => `${keyOf(item)} ${version}`)));
  for (const old of previous.fixes) {
    const entry = after.get(keyOf(old));
    if (entry && entry.added_at !== old.added_at) throw new Error(`${keyOf(old)}: added_at moved`);
    for (const version of old.fixed) {
      if (!entry?.fixed.includes(version) && !explained.has(`${keyOf(old)} ${version}`)) throw new Error(`${keyOf(old)}: ${version} left without a reason`);
    }
  }
}

/** A sudden wave is more likely a mistake than news. A person can let it through (`accept_volume`). */
export function checkVolume(previous, next, accepted) {
  if (!previous || accepted) return;
  const [before, after] = [previous.fixes, next.fixes].map((fixes) => new Set(fixes.flatMap((entry) => entry.fixed.map((version) => `${keyOf(entry)} ${version}`))));
  const added = [...after].filter((key) => !before.has(key)).length;
  const removed = [...before].filter((key) => !after.has(key)).length;
  if (added > Math.max(USUAL.added, before.size * USUAL.share)) throw new Error(`Unusual volume: ${added} fixed versions added`);
  if (removed > Math.max(USUAL.removed, before.size * USUAL.share / 2)) throw new Error(`Unusual volume: ${removed} fixed versions removed`);
}

/** Every address that is new since the previous file answers. */
export async function checkLinks(previous, next, request) {
  const known = new Set((previous?.fixes ?? []).map((entry) => entry.source_url));
  const queue = [...new Set(next.fixes.map((entry) => entry.source_url))].filter((url) => !known.has(url));
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let url = queue.pop(); url; url = queue.pop()) {
      const status = await request(url);
      if (status !== 200) throw new Error(`A source answers ${status}: ${url}`);
    }
  }));
}
