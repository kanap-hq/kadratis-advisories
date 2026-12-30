// Puts the entries of this pass next to those of the previous file.
// Nothing disappears silently: an entry, or a version of an entry, that leaves is written in the
// list of withdrawals with its reason.

import { keyOf } from './feed.mjs';
import { compareVersions } from './versions.mjs';

/** Each reason in words, for `feed/withdrawn.json`. */
export const REASONS = {
  not_affected: 'The notes say the product is not affected.',
  affected: 'The notes say this release is affected, or ask to upgrade.',
  conditional: 'The fix depends on a setting or on an edition.',
  not_fixed: 'The notes speak of the CVE as not fixed.',
  later: 'The notes announce the fix for later.',
  partial: 'The notes speak of a partial, completed or bypassed fix.',
  undone: 'The notes speak of a fix undone, or of a regression.',
  workaround: 'The notes speak of a workaround or a mitigation.',
  not_code: 'The notes speak of a test or of documentation.',
  earlier_fix: 'A later release comes back on the fix.',
  other_component: 'The notes speak of a chart or of a base image.',
  fixed_elsewhere: 'The notes place the fix in another release.',
  hidden_characters: 'The passage holds hidden characters.',
  link_to_another_cve: 'The passage links to another CVE than the one it names.',
  outside_the_table: 'The changelog names the CVE outside its table of fixed CVEs.',
  no_fix_wording: 'The notes name the CVE without speaking of a fix.',
  named_twice_in_a_branch: 'Two releases of one branch announce the same fix.',
  higher_version_before_fix: 'A higher version of the same branch came out before the fix.',
  higher_line_after_fix: 'A higher release line of the same branch opened too soon after the fix to be sure it has it.',
  component_still_affected: 'Red Hat says that a component of the product is still affected, or not fixed.',
  advisory_without_version: 'An advisory of Red Hat fixes the CVE without naming the version of the product.',
  advisory_of_another_product: 'Red Hat fixes the CVE in another product only.',
  record_not_published: 'CVE.org does not publish the record any more.',
  record_rejected: 'CVE.org rejected the CVE.',
  record_names_another_product: 'The CVE record does not name the product.',
  record_unreadable: 'The CVE record gives versions that cannot be compared.',
  record_disagrees: 'The CVE record contradicts the notes.',
  readings_disagree: 'Two language models read the page, and do not give the same versions.',
  taken_back: 'A person read the page and took the entry back.',
  no_longer_named: 'The notes of the release no longer name the CVE, or the release is gone.',
  product_removed: 'The robot no longer reads this product.',
  page_changed: 'The vendor changed its advisory, and no reading of the new one confirms the entry yet.',
  on_two_pages: 'Two advisories of the vendor speak of the CVE, and nothing says which one is right.',
  reading_off: 'The reading by a language model was switched off.',
};

/** Why a doubt (`uncertain_from`) ended while the entry stayed. */
export const LIFTED = {
  settled_by_notes: 'The notes of this branch, or of a newer one, now say it is fixed.',
  settled_by_record: 'The CVE record now bounds the versions, and leaves this branch out.',
  branch_gone: 'The vendor removed this branch.',
};

/** Whether the doubt of `old` ended, or starts at a newer branch, in `entry`. */
export const isLifted = (old, entry) => old.uncertain_from !== undefined
  && (entry.uncertain_from === undefined || compareVersions(entry.uncertain_from, old.uncertain_from) > 0);

/**
 * `previous`: the feed in place, or null. `entries`: those of this pass, without `added_at`.
 * `reasons`: key → why a CVE was set aside in this pass. `withdrawn`: the list so far.
 * `whyLifted(from, entry)`: a key of `LIFTED`, or null to keep the doubt.
 * Returns the next `fixes` and the next list of withdrawals.
 */
export function merge({ previous, entries, reasons, products, withdrawn, now, whyLifted = () => null }) {
  const before = new Map((previous?.fixes ?? []).map((entry) => [keyOf(entry), entry]));
  const firstAdded = new Map(withdrawn.map((item) => [keyOf(item), item.added_at]));
  const current = new Map(entries.map((entry) => [keyOf(entry), entry]));
  const left = [];
  const silent = (product) => (products[product]?.advisories ? 'page_changed' : 'no_longer_named');

  const fixes = entries.map((entry) => {
    const key = keyOf(entry);
    const old = before.get(key);
    const gone = old ? old.fixed.filter((version) => !entry.fixed.includes(version)) : [];
    if (gone.length > 0) left.push(withdrawal(old, gone, silent(old.product), now));
    const next = { ...entry, added_at: old?.added_at ?? firstAdded.get(key) ?? now };
    if (old && isLifted(old, entry)) {
      const reason = whyLifted(old.uncertain_from, entry);
      if (reason) left.push({ cve: old.cve, product: old.product, fixed: [], uncertain_from: old.uncertain_from, withdrawn_at: now, reason, explanation: LIFTED[reason], added_at: old.added_at });
      else next.uncertain_from = old.uncertain_from;
    }
    return next;
  });
  for (const [key, old] of before) {
    if (current.has(key)) continue;
    const reason = !Object.hasOwn(products, old.product) ? 'product_removed' : reasons.get(key) ?? silent(old.product);
    left.push(withdrawal(old, old.fixed, reason, now));
  }
  left.sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : 1));
  return { fixes, withdrawn: [...withdrawn, ...left] };
}

function withdrawal(entry, fixed, reason, now) {
  return { cve: entry.cve, product: entry.product, fixed, withdrawn_at: now, reason, explanation: REASONS[reason], added_at: entry.added_at };
}
