// Finds the CVEs a release note says it fixes.
// A note that names a CVE without fixing it is common (a dependency scanner, a known issue, a test,
// a documentation change). So a mention counts only when the wording around it speaks of a fix or of
// security, and any wording that leaves a doubt sets the CVE aside for the whole product.

const CVE = /\bCVE-\d{4}-\d{4,19}(?!\d)/g;
export const QUOTE_LIMIT = 500;

const FIXES = /\b(?:fix(?:e[sd]|ing)?|address(?:e[sd]|ing)?|resolv(?:e[sd]?|ing)|patch(?:e[sd]|ing)?|correct(?:s|ed)|remediat(?:es?|ed|ion)|security|vulnerabilit(?:y|ies)|CVEs?(?= fixed))\b/i;
const SECURITY_RELEASE = /\bsecurity (?:patch )?release\b/i;

/** Wording that leaves a doubt on whether this very release fixes the CVE. */
const DOUBTS = [
  ['not_affected', /\b(?:not|never|n't|isn't|aren't) (?:\w+ ){0,2}(?:affected|vulnerable|impacted|exploitable|applicable|concerned)\b|\bunaffected\b|\bfalse[- ]positive/i],
  ['not_fixed', /\b(?:not|never|n't|cannot|without) (?:\w+ ){0,3}(?:fix|address|resolve|patch|remediate)(?:e?[sd])?\b|\bunfixed\b|\bunpatched\b|\bno (?:fix|patch)\b|\bstill (?:affected|vulnerable|present)\b|\bremains?\b/i],
  ['later', /\b(?:will|to) be (?:\w+ )?(?:fixed|addressed|resolved|patched)\b|\bupcoming\b|\b(?:future|next) (?:release|version)\b|\bplanned\b/i],
  ['partial', /\bpartial(?:ly)?\b|\bincomplete\b|\bcomplet(?:e|es|ed|ing) (?:the |a |an )?(?:\w+ )?(?:fix|patch|mitigation)|\bfollow[- ]?up\b|\b(?:further|additional|extra|more) (?:\w+ )?(?:fix|patch|hardening|protection)|\bbypass(?:es)? (?:of|for|to|in) (?:the )?(?:\w+ )?(?:fix|patch|CVE)/i],
  ['undone', /\brevert(?:s|ed|ing)?\b|\brol(?:l|ls|led|ling)[- ]?back\b|\bregress(?:ion|ions|ed)?\b|\b(?:introduced|caused|broken) (?:by|in|with|since)\b/i],
  ['workaround', /\bwork-?arounds?\b|\bmitigat(?:e|es|ed|ing|ion|ions)\b|\bknown (?:issue|vulnerabilit|limitation)/i],
  ['not_code', /\btests? (?:for|that|case|cover)|\badd(?:s|ed)? (?:a |an |new )?(?:\w+ )?tests?\b|\btest coverage\b|\bdocs?\b|\bdocument(?:s|ed|ation)?\b|\bchangelog\b|\btypo\b|\bVEX\b|\btrivy|\bscanner|\bsuppress/i],
  ['earlier_fix', /\bCVE-\d{4}-\d{4,19}(?:\]\([^)]*\)|[\])])* (?:fix|patch|mitigation)\b|\b(?:after|since|despite|beyond|bypass(?:es|ed|ing)?) (?:the )?(?:\w+ ){0,3}\[?CVE-/i],
  ['other_component', /\bhelm[- ]?chart\b|\bbase image\b/i],
];
const FIXED_ELSEWHERE = /\b(?:fixed|patched|resolved|addressed) (?:in|since|with|by|as of) (?:the )?(?:version |release |v)*(\d+(?:\.\d+)+)/gi;

/** `[CVE-A](https://…CVE-B)`: the vendor mistook one for the other, and nothing says which. */
const LINKED_CVE = /\[[^\]]{0,20}(CVE-\d{4}-\d{4,19})[^\]]{0,20}\]\([^)\s]{0,300}(CVE-\d{4}-\d{4,19})/gi;

const HEADING = /^\s{0,3}#{1,6}\s+(.*)$|^\s*\*\*([^*]+)\*\*:?\s*$|^\s*<h[1-6][^>]*>(.*?)<\/h[1-6]>/i;
const UNDERLINE = /^\s{0,3}(?:=|-){3,}\s*$/;
const BLOCK_START = /^\s*(?:[-*+]|\d+[.)]|\||<li>)\s*/i;
/** Control characters, and the marks that reorder or hide text on screen. */
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

/**
 * The CVEs named in `notes`, the note of release `version`:
 * `[{ cve, quote, doubt }]`, one per CVE. `doubt` is null when the note says it fixes the CVE.
 */
export function readMentions(notes, version) {
  const lines = String(notes).split(/\r\n|\n|\r/);
  const intro = lines.slice(0, 40).join('\n').slice(0, 1500);
  const securityRelease = SECURITY_RELEASE.test(intro);
  const mentions = new Map();
  let heading = '';
  lines.forEach((line, index) => {
    const title = HEADING.exec(line);
    if (title) heading = title[1] ?? title[2] ?? title[3] ?? '';
    else if (UNDERLINE.test(line) && lines[index - 1]?.trim()) heading = lines[index - 1];
    const found = new Set(line.match(CVE) ?? []);
    if (found.size === 0) return;
    const block = blockAround(lines, index);
    for (const cve of found) {
      const doubt = doubtOf({ block, heading, version, securityRelease, line });
      const previous = mentions.get(cve);
      if (!previous) mentions.set(cve, { cve, quote: quoteOf(line, cve), doubt });
      // The same note can name a CVE twice, in its highlights then in its list of commits. A doubt wins;
      // a second mention that is only silent on the fix does not cancel a clear one.
      else if (previous.doubt === 'no_fix_wording') mentions.set(cve, { cve, quote: quoteOf(line, cve), doubt });
      else if (previous.doubt === null && doubt !== null && doubt !== 'no_fix_wording') previous.doubt = doubt;
    }
  });
  return [...mentions.values()];
}

function doubtOf({ block, heading, version, securityRelease, line }) {
  if (HIDDEN.test(line)) return 'hidden_characters';
  for (const [, label, target] of line.matchAll(LINKED_CVE)) if (label !== target.toUpperCase()) return 'link_to_another_cve';
  const context = `${heading}\n${block}`;
  for (const [name, wording] of DOUBTS) if (wording.test(context)) return name;
  for (const [, other] of context.matchAll(FIXED_ELSEWHERE)) if (other !== version) return 'fixed_elsewhere';
  return FIXES.test(context) || securityRelease ? null : 'no_fix_wording';
}

/** The paragraph or list item that holds line `index`, its continuation lines included, 40 lines at most on each side. */
function blockAround(lines, index) {
  let first = index;
  while (first > Math.max(0, index - 40) && !BLOCK_START.test(lines[first]) && lines[first - 1].trim() && !HEADING.test(lines[first - 1])) first -= 1;
  let last = index;
  while (last + 1 < Math.min(lines.length, index + 40) && lines[last + 1].trim() && !BLOCK_START.test(lines[last + 1]) && !HEADING.test(lines[last + 1])) last += 1;
  return lines.slice(first, last + 1).join('\n');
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
