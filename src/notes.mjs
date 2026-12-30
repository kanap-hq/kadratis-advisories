// Finds the CVEs a release note says it fixes.
// A note that names a CVE without fixing it is common (a dependency scanner, a known issue, a test,
// a documentation change). So a mention counts only when a fix is said close by, and any wording that
// leaves a doubt, in the passage or in whatever leads to it, sets the CVE aside for the whole product.

import { compareVersions } from './versions.mjs';

const CVE = /\bCVE-\d{4}-\d{4,19}(?!\d)/g;
export const QUOTE_LIMIT = 500;

/** Wording that says a fix is there. `address` or `resolve` alone can be a network term: they need their object. */
const FIXES = /\bfix(?:e[sd]|ing)?\b|\b(?:address|resolv|patch|correct|remediat)(?:e|es|ed|ing|s)?\b(?=[^.\n]{0,80}(?:CVE-|vulnerabilit|security|issue|flaw))/i;
/** `Security`, as the title of a list or the label of an item, is where vendors file their fixes. */
const SECURITY_TITLE = /^\W*(?::\w+:\W*)?security(?: updates?| patches| release)?\W*$/i;
const SECURITY_LABEL = /^\W*security\W*:|^\W*\[security\]/i;
const CHANGES_TITLE = /\bchanges\b/i;
const VENDOR_ADVISORY = /\]\(https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/security\/advisories\/GHSA-/i;
const SECURITY_RELEASE = /(?<!\b(?:not an?|next|upcoming|future|last|previous|earlier) )\bsecurity (?:patch )?release\b/i;

/** Wording that leaves a doubt on whether this very release fixes the CVE. */
const DOUBTS = [
  ['not_affected', /(?:\b(?:not|never)|n['’]t) (?:\w+ ){0,2}(?:affected|vulnerable|impacted|exploitable|applicable|concerned)\b|\bunaffected\b|\bfalse[- ]positive/i],
  ['affected', /\b(?:affected|impacted) by\b|\b(?:contains?|has|have|introduces?) (?:(?!fix|patch|resol|correct)\w+ ){0,3}(?:vulnerabilit(?!(?:y|ies) (?:fix|patch|correct))|security (?:issue|flaw|bug|hole)s?(?! (?:fix|patch|correct)))|\bplease (?:upgrade|update)\b(?! to v?\d)|\baffects? (?:this|the current|all|every)\b|\b(?:vulnerable|exposed) to \W{0,3}CVE-|\bpresent in (?:this|the)\b/i],
  ['not_fixed', /(?:\b(?:not|never|cannot|without|missing|lacks?)|n['’]t) (?:\w+ ){0,3}(?:fix|address|resolve|patch|remediate|included?|ship|make it)(?:e?[sd])?\b|\bunfixed\b|\bunpatched\b|\bno (?:fix|patch)\b|\bfix(?:es)? (?:is|are) available from\b|\bstill (?:affected|vulnerable|present)\b|\bremains?\b|\bnot yet\b|\byet to be\b|\bunresolved\b|\boutstanding\b|\b(?:fix|patch)(?:es)? (?:(?:is|are|still) )*pending\b|\bpending (?:an? |the )?(?:\w+ )?(?:fix|patch)|\bawait|\bwaiting (?:for|on)\b|\binvestigat|\b(?:open|unfixed) (?:issue|vulnerabilit)/i],
  ['later', /\b(?:will|to) be (?:\w+ )?(?:fixed|addressed|resolved|patched)\b|\bupcoming\b|\b(?:future|next) (?:release|version)\b|\bplanned\b|\bpostponed?\b|\bdeferred\b|(?<!\bas )\bsoon\b|\bworking on\b|\bin progress\b|\bto-?do\b/i],
  ['partial', /\bpartial(?:ly)?\b|\bincomplete\b|\bcomplet(?:e|es|ed|ing) (?:the |a |an )?(?:\w+ )?(?:fix|patch|mitigation)|\bfollow[- ]?up\b|\b(?:further|additional|extra|more) (?:\w+ )?(?:fix|patch|hardening|protection)|\bbypass(?:es)? (?:of|for|to|in) (?:the )?(?:\w+ )?(?:fix|patch|CVE)/i],
  ['undone', /\brevert(?:s|ed|ing)?\b|\bback(?:s|ed|ing)?(?: \w+){0,3} out\b|\bbackout\b|\bundo(?:es|ne|ing)?\b|~~|\b(?:remove|drop|disable)[sd]? the (?:\w+ )?(?:fix|patch)|\b(?:fix|patch)[^.\n]{0,60} (?:is|was|has been|were) (?:\w+ )?(?:removed|dropped|disabled)|\brol(?:l|ls|led|ling)[- ]?back\b|\bregress(?:ion|ions|ed)?\b|\b(?:introduced|caused|broken) (?:by|in|with|since)\b/i],
  ['workaround', /\bwork-?arounds?\b|\bmitigat(?:e|es|ed|ing|ion|ions)\b|\bknown (?:issue|vulnerabilit|limitation)/i],
  ['earlier_fix', /\bCVE-\d{4}-\d{4,19}(?:\]\([^)]*\)|[\])])* (?:fix|patch|mitigation)\b|\b(?:after|since|despite|beyond|bypass(?:es|ed|ing)?) (?:the )?(?:\w+ ){0,3}\[?CVE-/i],
  ['other_component', /\bhelm[- ]?chart\b|\bbase image\b/i],
];
/** The same, for the passage that says it. In a paragraph, they leave the list below alone, unless it introduces that list. */
const LOCAL_DOUBTS = [
  ['conditional', /\b(?:disabled|off) by default\b|\bopt[- ]in\b|\bonly (?:fixed|patched|available)\b|\bfixed (?:when|if|once|for)\b|\bonly (?:when|if|on|for|in)\b|\b(?:on|for|in) (?:\w+ ){1,2}only\b|\b(?:requires?|needs?) (?:an? |the |additional |manual )*(?:configuration|manual|setting|action)/i],
  ['not_code', /\btests? (?:for|that|case|cover)|\badd(?:s|ed)? (?:a |an |new )?(?:\w+ )?tests?\b|\btest coverage\b|\bdocs?\b|\bdocument(?:s|ed|ation)?\b|\bchangelog\b|\btypo\b|\bVEX\b|\btrivy|\bscanner|\bignor(?:e|es|ed|ing) (?:\w+ ){0,2}\W{0,3}CVE-|\bsuppress/i],
];
const VERSIONS = /(?<![\w.])v?(\d{1,9}(?:\.\d{1,9}){1,5})(?![\w.]*\d)/gi;
const TITLE_VERSION = /^\W*(?:version |release |v)?(\d{1,9}(?:\.\d{1,9}){1,5})/i;
const FIXED_ELSEWHERE = /\b(?:(?:fixed|patched|resolved|addressed) (?:in|since|with|by|as of)|(?:upgrad|updat)(?:e|ing) to) (?:the )?(?:version |release |v)*(\d+(?:\.\d+)+)/gi;

/** `[CVE-A](https://…CVE-B)`: the vendor mistook one for the other, and nothing says which. */
const LINKED_CVE = /\[[^\]]{0,20}(CVE-\d{4}-\d{4,19})[^\]]{0,20}\]\([^)\s]{0,300}(CVE-\d{4}-\d{4,19})/gi;

const ITEM = /^\s*(?:[-+]|\*(?!\*)|\d+[.)]\s|\||<li>)\s*(?=\S)/i;
/** The line of dashes under the header of a table, and a header that lists what is affected, or may be. */
const isTableRule = (line = '') => /^[|:\s-]+$/.test(line) && line.includes('-') && line.includes('|');
const AFFECTED_COLUMN = /(?:^|\|)[^|]*\b(?:affected|vulnerable|impacted)\b/i;
const BLANK = /^[-=|:\s]*$|^\s*<\/?(?:ul|ol|div|p|table|tbody)>\s*$/i;
/** Control characters, and the marks that reorder or hide text on screen. */
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

/**
 * The CVEs named in `notes`, the note of release `version`:
 * `[{ cve, quote, doubt }]`, one per CVE. `doubt` is null when the note says it fixes the CVE.
 */
export function readMentions(notes, version) {
  const written = String(notes).split(/\r\n|\n|\r/);
  // What a comment holds is not shown to anybody. The lines keep their numbers: a quote is always a line as written.
  const lines = written.join('\n').replace(/<!--[^]*?(?:-->|$)/g, (comment) => comment.replace(/[^\n]/g, ' ')).split('\n');
  const securityRelease = SECURITY_RELEASE.test(lines.slice(0, 40).join('\n').slice(0, 1500));
  const mentions = new Map();
  for (const passage of passagesOf(lines, version)) {
    for (const [i, line] of passage.lines.entries()) {
      const quoted = written[passage.first + i];
      for (const cve of new Set(line.match(CVE) ?? [])) {
        const doubt = doubtInLine(quoted) ?? passage.doubt ?? (securityRelease || passage.fixes ? null : 'no_fix_wording');
        const previous = mentions.get(cve);
        // The same note can name a CVE twice, in its highlights then in its list of commits. A doubt wins;
        // a second mention that is only silent on the fix does not cancel a clear one.
        if (!previous || previous.doubt === 'no_fix_wording') mentions.set(cve, { cve, quote: quoteOf(quoted, cve), doubt });
        else if (previous.doubt === null && doubt !== 'no_fix_wording') previous.doubt = doubt;
      }
    }
  }
  return [...mentions.values()];
}

/**
 * The note cut into titles, paragraphs and list items, in order: `[{ lines, first, doubt, fixes }]`.
 * A doubt counts wherever it stands: in the passage, in any title above it, in the paragraphs since the
 * last title, in the items it sits under. The fix must be said closer: the last title, the last
 * paragraph, the items above, or the passage itself.
 */
function passagesOf(lines, version) {
  const passages = [];
  let titles = [];
  let paragraphs = [];
  let items = [];
  let folds = [];
  let table = null;
  for (let index = 0; index < lines.length; index += 1) {
    if (!lines[index].trim()) table = null;
    if (BLANK.test(lines[index])) continue;
    const title = titleAt(lines, index);
    const first = index;
    if (!title) while (index + 1 < lines.length && !BLANK.test(lines[index + 1]) && !ITEM.test(lines[index + 1]) && !titleAt(lines, index + 1)) index += 1;
    const own = lines.slice(first, index + 1);
    const isItem = !title && ITEM.test(own[0]);
    const depth = /^\s*/.exec(own[0])[0].replaceAll('\t', '    ').length;
    if (title) {
      titles = titles.filter(({ level }) => level < title.level);
      paragraphs = [];
      items = [];
    } else items = items.filter((item) => item.depth < depth);

    const text = title?.text ?? own.join('\n');
    const passage = { lines: own, depth, level: title?.level, ...sayingOf(text, version, Boolean(title)) };
    if (isTableRule(lines[index + 1]) && text.includes('|')) table = { doubt: AFFECTED_COLUMN.test(text) ? 'affected' : passage.doubt };
    const above = [...folds, ...titles, ...paragraphs, ...items, ...(table ? [table] : [])];
    const near = [titles.at(-1), paragraphs.at(-1), ...items].filter(Boolean);
    passages.push({
      lines: own,
      first,
      doubt: passage.doubt ?? above.find(({ doubt }) => doubt)?.doubt ?? null,
      fixes: passage.fixes || near.some(({ fixes }) => fixes) || (CHANGES_TITLE.test(titles.at(-1)?.text) && VENDOR_ADVISORY.test(text)),
    });
    passage.text = title?.text;
    // The title of a folded section covers it whole, whatever titles it holds.
    if (/<\/details>/i.test(text)) folds = folds.slice(0, -1);
    if (/<summary>/i.test(text)) folds.push(passage);
    if (title) titles.push(passage);
    else if (isItem) items.push(passage);
    else {
      if (passage.local && !/:\W*$/.test(text)) passage.doubt = null;
      // Only the last paragraph can say the fix; of the others, one doubt is enough.
      paragraphs = [...paragraphs.filter(({ doubt }) => doubt).slice(0, 1), passage];
    }
  }
  return passages;
}

/** What one text says by itself: `doubt`, or null; whether it is only a `local` one; whether the text `fixes`. */
function sayingOf(text, version, isTitle) {
  // An address is not a sentence: `/security/advisories/` says nothing.
  const said = text.replace(/https?:\/\/[^\s)>"]+/g, '');
  const elsewhere = [...said.matchAll(FIXED_ELSEWHERE)].some(([, other]) => other !== version)
    || (isTitle && (TITLE_VERSION.exec(said)?.[1] ?? version) !== version);
  // A later version of the same line, named without this one: the fix is probably there.
  const named = [...said.matchAll(VERSIONS)].map(([, other]) => other);
  const later = !named.includes(version) && named.some((other) => Number.parseInt(other, 10) === Number.parseInt(version, 10) && compareVersions(other, version) > 0);
  const sure = wordingIn(DOUBTS, said) ?? (elsewhere ? 'fixed_elsewhere' : null);
  return {
    doubt: sure ?? wordingIn(LOCAL_DOUBTS, said) ?? (later ? 'fixed_elsewhere' : null),
    local: sure === null,
    fixes: FIXES.test(said) || SECURITY_TITLE.test(said) || SECURITY_LABEL.test(said),
  };
}

/** The doubt a line says by itself, whatever stands around it: `hidden_characters`, a wording of `DOUBTS`, or null. */
export const doubtOf = (line) => (HIDDEN.test(line) ? 'hidden_characters' : wordingIn(DOUBTS, line));

const wordingIn = (doubts, text) => doubts.find(([, wording]) => wording.test(text))?.[0] ?? null;

function doubtInLine(line) {
  if (HIDDEN.test(line)) return 'hidden_characters';
  return [...line.matchAll(LINKED_CVE)].some(([, label, target]) => label !== target.toUpperCase()) ? 'link_to_another_cve' : null;
}

/** The title written on line `index`, with its level: 1 to 6, or 7 for a line in bold. Null for any other line. */
function titleAt(lines, index) {
  const line = lines[index];
  const marked = /^\s{0,3}(#{1,6})\s+(.*)$/.exec(line);
  if (marked) return { level: marked[1].length, text: marked[2] };
  const html = /^\s*<h([1-6])[^>]*>(.*?)<\/h[1-6]>/i.exec(line);
  if (html) return { level: Number(html[1]), text: html[2] };
  const underline = !ITEM.test(line) && !BLANK.test(line) && /^\s{0,3}(={3,}|-{3,})\s*$/.exec(lines[index + 1] ?? '');
  if (underline) return { level: underline[1][0] === '=' ? 1 : 2, text: line };
  const bold = /^\s*\*\*([^*]+)\*\*:?\s*$/.exec(line);
  return bold ? { level: 7, text: bold[1] } : null;
}

/** The line itself, or, when it is too long, the part of it around the CVE, cut between words. */
function quoteOf(line, cve) {
  const text = line.trim();
  if (text.length <= QUOTE_LIMIT) return text;
  const at = text.search(new RegExp(`\\b${cve}(?!\\d)`));
  let start = Math.max(0, at - 200);
  let end = Math.min(text.length, start + QUOTE_LIMIT);
  if (start > 0) start = Math.min(at, text.indexOf(' ', start) + 1 || at);
  if (end < text.length) end = Math.max(at + cve.length, text.lastIndexOf(' ', end));
  return text.slice(start, end).trim();
}
