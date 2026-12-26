import assert from 'node:assert/strict';
import test from 'node:test';
import { QUOTE_LIMIT, readMentions } from '../src/notes.mjs';

const doubtOf = (notes, version = '1.2.3') => readMentions(notes, version).map(({ cve, doubt }) => [cve, doubt]);

test('passages that announce a fix', () => {
  for (const notes of [
    '- Security: Fix CVE-2026-142621',
    '### Security Updates\n\n* [**CVE-2026-53490**](https://github.com/containerd/containerd/security/advisories/GHSA-f8w3-6xjc-xvf6)',
    'This is a security release.\n\n### Notable Changes\n\n* (CVE-2026-143941) http2: keep FileHandle alive during in-flight reads',
    'Critical bug fixes\n==================\n* CVE-2026-27852: Messages with a huge number of addresses\n  could result in excessive memory usage.',
    '<h3>Security fixes</h3>\n<ul>\n<li><a href="https://x">#1</a> [CVE-2026-118425] Redirect URI Domain Allowlist Bypass <code>oidc</code></li>',
    '**CVE fixed:**\n- [CVE-2026-54763](https://nvd.nist.gov/vuln/detail/CVE-2026-54763)',
  ]) assert.deepEqual(readMentions(notes, '1.2.3').map(({ doubt }) => doubt), [null], notes);
});

test('passages that name a CVE without a sure fix', () => {
  for (const [notes, doubt] of [
    ['- Security: this product is not affected by CVE-2026-1000', 'not_affected'],
    ['- Security: CVE-2026-1000 is not fixed in this release', 'not_fixed'],
    ['- Security: CVE-2026-1000 will be fixed in 1.3', 'later'],
    ['- This completes the fix for CVE-2026-52844.', 'partial'],
    ['- Revert the fix for CVE-2026-1000', 'undone'],
    ['## Known issues\n- Fix pending for CVE-2026-1000', 'workaround'],
    ['* CVE-2026-125939: Add a test for the script debugger use-after-free, security', 'not_code'],
    ['* website/docs: fix email link in CVE-2026-40166 (cherry-pick #22331)', 'not_code'],
    ['* security: [CVE-2026-97848] Protocol mapper with jsonType=JSON bypasses CVE-2026-16102 fix', 'earlier_fix'],
    ['* Fixed: Authenticator Reference is incorrectly masked after CVE-2026-16104 fix', 'earlier_fix'],
    ['* CVE-2026-1000 was fixed in 1.4.0', 'fixed_elsewhere'],
    ['* CVE-2026-1000', 'no_fix_wording'],
    ['CVE: security fix [CVE-2024-45410](https://www.cve.org/CVERecord?id=CVE-2024-52003)', 'link_to_another_cve'],
    ['- Security: Fix CVE-2026-1000 \u202egnp.exe', 'hidden_characters'],
  ]) assert.ok(readMentions(notes, '1.2.3').every((mention) => mention.doubt === doubt), `${notes} → ${JSON.stringify(doubtOf(notes))}`);
});

test('a doubt on the next line of the same item counts', () => {
  assert.deepEqual(doubtOf('## Security\n* CVE-2026-1000: crash in the parser,\n  only partially addressed here.\n* CVE-2026-1001: another'), [['CVE-2026-1000', 'partial'], ['CVE-2026-1001', null]]);
});

test('a longer number is another CVE, and a shortened one is not a name', () => {
  assert.deepEqual(doubtOf('- Fix CVE-2026-14262 and CVE-2026-73511/73551').map(([cve]) => cve), ['CVE-2026-14262', 'CVE-2026-73511']);
});

test('the quote is the vendor\'s own text, short, and names the CVE', () => {
  const notes = `- Security: fix ${'word '.repeat(300)}CVE-2026-1000 ${'word '.repeat(300)}`;
  const [{ quote }] = readMentions(notes, '1.2.3');
  assert.ok(quote.length <= QUOTE_LIMIT && quote.includes('CVE-2026-1000') && notes.includes(quote));
});

test('a hostile note is read in a moment', () => {
  const started = Date.now();
  readMentions('fix CVE-2026-1000\n'.repeat(8000), '1.2.3');
  readMentions(`${'[CVE-2026-1000 '.repeat(8000)}\n${'without a '.repeat(12000)} CVE-2026-1001\n${'**'.repeat(60000)}`, '1.2.3');
  assert.ok(Date.now() - started < 3000, `${Date.now() - started} ms`);
});
