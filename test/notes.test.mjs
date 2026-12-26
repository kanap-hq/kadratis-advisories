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
    '## Security\n\nTwo flaws, reported by the community.\n\n- CVE-2026-1000: crash\n- CVE-2026-1001: another',
    'This release contains fixes for security vulnerabilities, see the documentation.\n\n* Check the origin of requests (CVE-2026-1000)',
    '## Known issues\n- Slow start\n\n## Security\n- CVE-2026-1000: crash',
    '<h3>Security fixes</h3>\n<li>[CVE-2026-133221] Pending required actions bypassed</li>',
    '## Security\n\n| CVE | Component |\n|---|---|\n| CVE-2026-1000 | parser |',
    '## Security\n\n| Affected | Since |\n|---|---|\n| parser | 1.0 |\n\n- CVE-2026-1000: crash',
    '**CVE fixed:**\n- [CVE-2026-54763](https://nvd.nist.gov/vuln/detail/CVE-2026-54763)',
  ]) assert.deepEqual(readMentions(notes, '1.2.3').map(({ doubt }) => doubt).filter(Boolean), [], notes);
});

test('passages that name a CVE without a sure fix', () => {
  for (const [notes, doubt] of [
    ['- Security: this product is not affected by CVE-2026-1000', 'not_affected'],
    ['- Security: CVE-2026-1000 is not fixed in this release', 'not_fixed'],
    ['- Security: CVE-2026-1000 will be fixed in 1.3', 'later'],
    ['- This completes the fix for CVE-2026-52844.', 'partial'],
    ['- Revert the fix for CVE-2026-1000', 'undone'],
    ['## Known issues\n- Fix for the next release: CVE-2026-1000', 'later'], ['## Known issues\n- Fix pending for CVE-2026-1000', 'not_fixed'],
    ['* CVE-2026-125939: Add a test for the script debugger use-after-free, security', 'not_code'],
    ['* website/docs: fix email link in CVE-2026-40166 (cherry-pick #22331)', 'not_code'],
    ['* security: [CVE-2026-97848] Protocol mapper with jsonType=JSON bypasses CVE-2026-16102 fix', 'earlier_fix'],
    ['* Fixed: Authenticator Reference is incorrectly masked after CVE-2026-16104 fix', 'earlier_fix'],
    ['* CVE-2026-1000 was fixed in 1.4.0', 'fixed_elsewhere'],
    ['* CVE-2026-1000', 'no_fix_wording'],
    ['CVE: security fix [CVE-2024-45410](https://www.cve.org/CVERecord?id=CVE-2024-52003)', 'link_to_another_cve'],
    ['- Security: Fix CVE-2026-1000 \u202egnp.exe', 'hidden_characters'],
    // The doubt stands above the passage: an introducing sentence, a parent item, a title higher up.
    ['## Security\nThe following are not fixed yet:\n\n- CVE-2026-1000: crash', 'not_fixed'],
    ['## Security\nThe following are not fixed yet:\n\nIn the parser:\n\n- CVE-2026-1000: crash', 'not_fixed'],
    ['## Known issues\n### Security\n- CVE-2026-1000: crash', 'workaround'],
    ['Known issues\n---\n#### Security\n- CVE-2026-1000: crash', 'workaround'],
    ['## Security\n- Not fixed yet:\n  - Parser:\n    - CVE-2026-1000: crash', 'not_fixed'],
    ['## Security\n- Not fixed yet:\n\n  CVE-2026-1000: crash', 'not_fixed'],
    // The words "security" and "vulnerability" announce no fix.
    ['- Security: affected by CVE-2026-1000, upgrade to 2.1.5', 'affected'],
    ['- Security: see CVE-2026-1000, upgrade to 2.1.5', 'fixed_elsewhere'],
    ['- Security: back out the fix for CVE-2026-1000', 'undone'],
    ['- Security: backed the parser change out, CVE-2026-1000', 'undone'],
    ['This release contains a security vulnerability, CVE-2026-1000, please upgrade', 'affected'],
    ['**Warning: v1.2.3 contains a critical vulnerability, CVE-2023-22651. Customers currently on v1.2.3 should upgrade to v1.2.4 as soon as possible.**', 'affected'],
    ['The security vulnerability CVE-2026-1000 concerns the parser', 'no_fix_wording'],
    ['## Security\n- CVE-2026-1000 affects this release', 'affected'],
    ['## Security\n> [!WARNING]\n> This version is vulnerable to CVE-2026-1000', 'affected'],
    ['## Security\n- CVE-2026-1000: a fix is available in 1.2.4', 'fixed_elsewhere'],
    ['# 1.2.2\n## Security\n- CVE-2026-1000: crash', 'fixed_elsewhere'],
    ['## Security\n- CVE-2026-1000: we are working on a fix', 'later'],
    ['## Security\n- Patch CVE-2026-1000, off by default', 'conditional'],
    ['## Security\n- Fix for CVE-2026-1000 was removed', 'undone'],
    ['CVE-2026-2000 fix: opt-in from now on.\n\nSecurity fixes:\n- CVE-2026-1000', 'earlier_fix'],
    ['<details><summary>Not fixed yet</summary>\n\n## Security\n- CVE-2026-1000\n</details>', 'not_fixed'],
    ['## Security\n- The fix for CVE-2026-1000 is not included in this release', 'not_fixed'],
    ['## Security\n- This build is missing the fix for CVE-2026-1000', 'not_fixed'],
    ['## Security\n- CVE-2026-1000 did not make it into this release', 'not_fixed'],
    ["## Security\n- CVE-2026-1000: won't fix", 'not_fixed'],
    ['## Security\n- CVE-2026-1000: we won’t fix it', 'not_fixed'],
    ['## Security\n- CVE-2026-1000: will not fix', 'not_fixed'],
    ['## Security\n- CVE-2026-1000: waiting for upstream', 'not_fixed'],
    ['## Security\n- CVE-2026-1000: pending a fix', 'not_fixed'],
    ['## Security\n- CVE-2026-1000: closed only when strict mode is enabled', 'conditional'],
    ['## Security\n- Fix CVE-2026-1000 on Windows only', 'conditional'],
    ['## Security\n- Ignore CVE-2026-1000', 'not_code'],
    ['## Security\n\n| CVE | Affected |\n|---|---|\n| CVE-2026-1001 | no |\n| CVE-2026-1000 | yes |', 'affected'],
    ['## Security\n\nCVE | Affected versions\n--- | ---\nCVE-2026-1000 | all', 'affected'],
    ['This is not a security release.\n\n- CVE-2026-1000: crash', 'no_fix_wording'],
  ]) assert.ok(readMentions(notes, '1.2.3').every((mention) => mention.doubt === doubt) && readMentions(notes, '1.2.3').length > 0, `${notes} → ${JSON.stringify(doubtOf(notes))}`);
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

test('a comment, which nobody sees, names nothing, and moves no line', () => {
  assert.deepEqual(readMentions('<!--\n## Security\n- Fix CVE-2026-1000\n-->\n- Fix CVE-2026-1001 <!-- by us -->', '1.2.3'), [{ cve: 'CVE-2026-1001', quote: '- Fix CVE-2026-1001 <!-- by us -->', doubt: null }]);
});

test('a hostile note is read in a moment', () => {
  const started = Date.now();
  readMentions('fix CVE-2026-1000\n'.repeat(8000), '1.2.3');
  readMentions(`${'[CVE-2026-1000 '.repeat(8000)}\n${'without a '.repeat(12000)} CVE-2026-1001\n${'**'.repeat(60000)}`, '1.2.3');
  readMentions(`a|b\n${' '.repeat(20000)}- x CVE-2026-1000`, '1.2.3');
  readMentions(`${'<!--'.repeat(20000)}`, '1.2.3');
  readMentions(`fix CVE-2026-1000 ${'1.2.3.4.5.6.'.repeat(10000)}\n${'- a\n'.repeat(20000)}`, '1.2.3');
  assert.ok(Date.now() - started < 3000, `${Date.now() - started} ms`);
});
