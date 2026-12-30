// The products whose vendor speaks in advisories, one page for several products and several CVEs: Cisco today. Every
// version of these pages is read by the model (`reading.mjs`), checked (`evidence.mjs`), then checked again here.

import { affectedOn } from './cisco.mjs';
import { blocksOf } from './cve.mjs';
import { isProduct } from './evidence.mjs';
import { keyOf } from './feed.mjs';
import { each } from './github.mjs';
import { quotes } from './quotes.mjs';
import { askAdvisory, AT_ONCE, entryFromPage, quotable } from './reading.mjs';
import { verdict } from './verdict.mjs';
import { branchAfter, compareVersions, isComparable, isVersion } from './versions.mjs';

/** The products of `products.json` read this way, and the others. */
export function splitByPages(products) {
  const split = (paged) => Object.fromEntries(Object.entries(products).filter(([, product]) => (product.advisories !== undefined) === paged));
  return [split(true), split(false)];
}

/**
 * What to ask on `pages`: `{ questions, aside }`. One question for each CVE and each product that its record names.
 * `questions`: `[{ cve, productKey, product, page, affected, others }]`; `aside`: `[{ cve, product, reason, page }]`.
 */
export function questionsOn({ pages, records }, products) {
  const found = new Map();
  for (const page of pages) {
    for (const cve of page.cves) {
      const record = records.get(cve) ?? null;
      for (const [productKey, product] of Object.entries(products)) {
        if (!record?.containers || blocksOf(record, product).length === 0) continue;
        const names = [...page.families, ...Object.values(products).flatMap((other) => [other.name, ...other.called])];
        const question = { cve, productKey, product, page, affected: affectedOn(page, cve, product, record), others: names.filter((name) => !isProduct(name, product)) };
        const key = `${productKey} ${cve}`;
        found.set(key, [...(found.get(key) ?? []), question]);
      }
    }
  }
  const [questions, aside] = [[], []];
  for (const same of found.values()) {
    // Two pages on one CVE: nothing says which one is right.
    const reason = records.get(same[0].cve).cveMetadata?.state !== 'PUBLISHED' ? 'record_rejected' : same.length > 1 ? 'on_two_pages' : null;
    if (reason) aside.push(...same.map(({ cve, productKey, page }) => ({ cve, product: productKey, reason, page: page.id })));
    else questions.push(same[0]);
  }
  return { questions, aside };
}

/**
 * Reads what `readCisco` found: `{ entries, aside, questions }`. The questions without an answer come first, and among
 * them those of the entries in place, `published`: their page changed. What only needs a second look comes last.
 */
export async function readPages({ found, products, reader, published = new Set() }) {
  const { questions, aside } = questionsOn(found, products);
  const entries = [];
  const rankOf = ({ one: { cve, productKey }, question }) => (!question || reader.isRead(question) ? 2 : published.has(`${productKey} ${cve}`) ? 0 : 1);
  const ranked = questions.map((one) => ({ one, question: askAdvisory(one) })).map((each) => ({ ...each, rank: rankOf(each) }));
  await each(ranked.sort((a, b) => a.rank - b.rank), AT_ONCE, async ({ one, question }) => {
    const { entry, why } = question ? await reader.read(question, (answer) => entryFromPage(answer, one)) : { why: 'too_long' };
    if (entry) entries.push(entry);
    else aside.push({ cve: one.cve, product: one.productKey, reason: why, page: one.page.id });
  });
  return { entries, aside, questions };
}

/**
 * The last look at the entries read on these pages: the quote and every version are on the page, and no version that
 * the vendor holds as affected reads `fixed`, or `not_concerned`, whatever the branches of the reader.
 */
export function checkAgainstPages(entries, questions) {
  const asked = new Map(questions.map((question) => [`${question.productKey} ${question.cve}`, question]));
  for (const entry of entries) {
    const { page, affected } = asked.get(keyOf(entry)) ?? {};
    if (!page || page.url !== entry.source_url) throw new Error(`${keyOf(entry)}: its page was not read`);
    const text = quotable(page);
    if (!quotes(text, entry.quote)) throw new Error(`${keyOf(entry)}: the quote is not on the page`);
    if (!entry.fixed.every((version) => isVersion(version) && entry.quote.includes(version))) throw new Error(`${keyOf(entry)}: a version is not in the quote`);
    if (isComparable(entry) && entry.uncertain_from !== branchAfter([...entry.fixed].sort(compareVersions).at(-1))) throw new Error(`${keyOf(entry)}: nothing covers the newer branches`);
    for (const installed of affected) {
      const said = [null, /^\d+\.\d+/.exec(installed)?.[0]].map((branch) => verdict(entry, branch, installed, { branchReleased: '2000-01-01', generatedAt: '2000-01-02T00:00:00Z' }));
      if (said.includes('fixed') || said.includes('not_concerned')) throw new Error(`${keyOf(entry)}: ${installed}, that the vendor holds as affected, would read as fixed`);
    }
  }
}
