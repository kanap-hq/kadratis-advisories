// The feed as text: written always the same way, and refused when it breaks FORMAT.md.

import { gunzipSync, gzipSync } from 'node:zlib';
import { branchIsNewer, compareVersions, isComparable, isVersion } from './versions.mjs';
import { QUOTE_LIMIT } from './notes.mjs';

export const FORMAT = 1;
/** The `method` of what a language model read. */
export const READING = 'ai_reading';
export const COMPRESSED_LIMIT = 10 * 1024 * 1024;
export const TEXT_LIMIT = 100 * 1024 * 1024;

export const CVE_ID = /^CVE-\d{4}-\d{4,19}$/;
export const PRODUCT_KEY = /^[a-z0-9][a-z0-9-]*$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
/** The pages the robot quotes: a release on GitHub, a section of a changelog there, or an advisory of Red Hat or of Cisco. */
const PAGE = /^https:\/\/(?:github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/(?:releases\/tag\/[A-Za-z0-9._%+/-]+|blob\/[a-z]+\/[A-Z]+\.md#[a-z0-9-]+)|access\.redhat\.com\/errata\/RHSA-\d{4}:\d{3,7}|sec\.cloudapps\.cisco\.com\/security\/center\/content\/CiscoSecurityAdvisory\/cisco-sa-[A-Za-z0-9_-]+)$/;
const FIELDS = ['cve', 'product', 'fixed', 'uncertain_from', 'status', 'method', 'added_at', 'source_url', 'quote'];

export const keyOf = (entry) => `${entry.product} ${entry.cve}`;

/** A date as the feed writes it: UTC, to the second. */
export const instant = (date) => `${date.toISOString().slice(0, 19)}Z`;

const isInstant = (text) => typeof text === 'string' && INSTANT.test(text) && !Number.isNaN(Date.parse(text));

function compareEntries(a, b) {
  if (a.product !== b.product) return a.product < b.product ? -1 : 1;
  const [x, y] = [a.cve.split('-'), b.cve.split('-')];
  return Number(x[1]) - Number(y[1]) || x[2].length - y[2].length || (x[2] < y[2] ? -1 : Number(x[2] !== y[2]));
}

/** The text of the feed. The same entry is the same line from one pass to the next. */
export function serialize({ generated_at: generatedAt, fixes }) {
  const lines = [...fixes].sort(compareEntries).map((entry) => JSON.stringify(entry, FIELDS));
  const body = lines.length ? `\n${lines.join(',\n')}\n` : '';
  return `{"format":${FORMAT},"generated_at":${JSON.stringify(generatedAt)},"fixes":[${body}],"recognition":[]}\n`;
}

/** Reads the text of a feed. Throws on anything FORMAT.md does not allow. */
export function parse(text) {
  const feed = JSON.parse(text);
  if (feed?.format !== FORMAT) throw new Error('Unknown feed format');
  if (!isInstant(feed.generated_at)) throw new Error('The feed has no valid generated_at');
  if (!Array.isArray(feed.fixes) || !Array.isArray(feed.recognition)) throw new Error('The feed lacks its lists');
  const seen = new Set();
  feed.fixes.forEach((entry, index) => {
    const problem = problemOf(entry);
    if (problem) throw new Error(`Entry ${index + 1} is not valid: ${problem}`);
    if (seen.has(keyOf(entry))) throw new Error(`Entry ${index + 1} repeats a CVE and a product`);
    seen.add(keyOf(entry));
  });
  return feed;
}

/** What is wrong with an entry, without quoting it: its text comes from outside. */
function problemOf(entry) {
  if (!entry || typeof entry !== 'object') return 'not an object';
  if (!CVE_ID.test(entry.cve)) return 'cve';
  if (!PRODUCT_KEY.test(entry.product)) return 'product';
  if (!Array.isArray(entry.fixed) || entry.fixed.length < 1 || entry.fixed.length > 50) return 'fixed';
  if (!entry.fixed.every(isVersion)) return 'fixed';
  if (new Set(entry.fixed).size !== entry.fixed.length) return 'fixed, twice the same';
  if (isComparable({ fixed: entry.fixed }) && entry.fixed.some((version, i) => i > 0 && compareVersions(entry.fixed[i - 1], version) >= 0)) return 'fixed, out of order';
  if (Object.hasOwn(entry, 'uncertain_from')) {
    if (!isVersion(entry.uncertain_from)) return 'uncertain_from';
    if (isComparable(entry) && !branchIsNewer(entry.uncertain_from, entry.fixed.at(-1))) return 'uncertain_from';
  }
  // A status this version does not know is accepted: it reads as `to_confirm`.
  if (typeof entry.status !== 'string' || !/^[a-z_]{1,40}$/.test(entry.status)) return 'status';
  if (typeof entry.method !== 'string' || !/^[a-z_]{1,40}$/.test(entry.method)) return 'method';
  if (!isInstant(entry.added_at)) return 'added_at';
  if (typeof entry.source_url !== 'string' || !PAGE.test(entry.source_url)) return 'source_url';
  if (typeof entry.quote !== 'string' || entry.quote.length > QUOTE_LIMIT) return 'quote';
  if (/[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/.test(entry.quote)) return 'quote, hidden characters';
  if (!namesCve(entry.quote, entry.cve)) return 'quote, without the CVE';
  return null;
}

/** Whether the text names this very CVE: `CVE-2026-1234` is not in `CVE-2026-12345`. */
export function namesCve(text, cve) {
  return new RegExp(`(?<![A-Za-z0-9])${cve}(?!\\d)`).test(text);
}

export const compress = (text) => gzipSync(text, { level: 9 });

export function decompress(bytes) {
  if (bytes.length > COMPRESSED_LIMIT) throw new Error('The feed is too large');
  return gunzipSync(bytes, { maxOutputLength: TEXT_LIMIT }).toString('utf8');
}
