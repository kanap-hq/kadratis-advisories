import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { compress, instant, serialize } from '../src/feed.mjs';
import { publicKey, sign, verify } from '../src/signature.mjs';

/** Throwaway keys, made for each run and never written but in the temporary folder. */
function newKey(type = 'ed25519') {
  const { publicKey: open, privateKey } = generateKeyPairSync(type, type === 'rsa' ? { modulusLength: 2048 } : {});
  return { open: open.export({ type: 'spki', format: 'pem' }), secret: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}
const [current, backup, stranger] = [newKey(), newKey(), newKey()];
const keys = [publicKey(current.open), publicKey(backup.open)];
const bytes = Buffer.from('the exact bytes');

test('both keys are accepted, no other', () => {
  for (const { secret } of [current, backup]) assert.ok(verify(bytes, sign(bytes, secret, keys), keys));
  const foreign = sign(bytes, stranger.secret, [publicKey(stranger.open)]);
  assert.equal(verify(bytes, foreign, keys), false);
  assert.throws(() => sign(bytes, stranger.secret, keys), /matches none/);
});

test('one changed byte, or a signature written otherwise, is refused', () => {
  const signature = sign(bytes, current.secret, keys);
  assert.equal(verify(Buffer.from('the exact byteS'), signature, keys), false);
  for (const wrong of ['', 'x', signature.slice(4), `${signature}${signature}`, Buffer.alloc(64).toString('base64')]) assert.equal(verify(bytes, wrong, keys), false);
});

test('a key of another kind is refused, and an error never shows the key', () => {
  const rsa = newKey('rsa');
  assert.throws(() => publicKey(rsa.open), /Ed25519/);
  assert.throws(() => publicKey(current.secret), /Not a public key/);
  assert.throws(() => sign(bytes, rsa.secret, keys), /not an Ed25519/);
  const broken = current.secret.replace('MC4', 'XXX');
  assert.throws(() => sign(bytes, broken, keys), (error) => error.message === 'The signing key cannot be read' && !error.cause);
});

// The commands, run in a copy of the repository.
const root = mkdtempSync(join(tmpdir(), 'advisories-'));
test.after(() => rmSync(root, { recursive: true, force: true }));
for (const name of ['src', 'package.json', 'reading.json', 'refused.json', 'sign.mjs', 'verify.mjs', 'check-freshness.mjs']) cpSync(new URL(`../${name}`, import.meta.url), join(root, name), { recursive: true });
writeFileSync(join(root, 'products.json'), JSON.stringify({ server: { name: 'Server', repository: 'acme/server', stable_tag: '^v(\\d+\\.\\d+\\.\\d+)$', branches: ['2.1'], cve_names: [['Acme', 'Server']], cpe_products: [] } }));
mkdirSync(join(root, 'keys'));
writeFileSync(join(root, 'keys/current.pub.pem'), current.open);
writeFileSync(join(root, 'keys/backup.pub.pem'), backup.open);

const run = (script, args = [], env = {}) => new Promise((done) => {
  execFile(process.execPath, [join(root, script), ...args], { env: { PATH: process.env.PATH, ...env } }, (error, stdout, stderr) => done({ code: error?.code ?? 0, output: stdout + stderr }));
});
const entry = {
  cve: 'CVE-2026-1000', product: 'server', fixed: ['2.1.4'], status: 'confirmed', method: 'release_notes', added_at: '2026-12-26T10:00:00Z',
  source_url: 'https://github.com/acme/server/releases/tag/v2.1.4', quote: 'fix CVE-2026-1000',
};
const prepare = (text, withdrawn = '[]\n') => {
  mkdirSync(join(root, 'out'), { recursive: true });
  writeFileSync(join(root, 'out/feed.json'), text);
  writeFileSync(join(root, 'out/withdrawn.json'), withdrawn);
};
const minutesAgo = (minutes) => instant(new Date(Date.now() - minutes * 60_000));
const out = join(root, 'out');

test('sign, then verify; a failure leaves the previous feed in place', async () => {
  prepare(serialize({ generated_at: minutesAgo(30), fixes: [entry] }));
  const waiting = await run('sign.mjs', [out], { FEED_SIGNING_KEY: current.secret });
  assert.match(waiting.output, /Fixed versions: 1 added, 0 removed, 0 before\.[^]*a person must accept the first one/);
  const missing = await run('sign.mjs', [out]);
  assert.equal(missing.code, 2);
  const foreign = await run('sign.mjs', [out], { FEED_SIGNING_KEY: stranger.secret, ACCEPT_VOLUME: 'true' });
  assert.notEqual(foreign.code, 0);
  assert.equal(existsSync(join(root, 'feed/feed.json.gz')), false);

  const signed = await run('sign.mjs', [out], { FEED_SIGNING_KEY: current.secret, ACCEPT_VOLUME: 'true' });
  assert.equal(signed.code, 0, signed.output);
  for (const line of current.secret.split('\n').slice(1, -2)) for (const { output } of [missing, foreign, signed]) assert.ok(!output.includes(line));
  assert.equal((await run('verify.mjs')).code, 0);

  const before = readFileSync(join(root, 'feed/feed.json.gz'));
  for (const text of [
    serialize({ generated_at: minutesAgo(1), fixes: [] }), // an entry leaves without a reason
    `${serialize({ generated_at: minutesAgo(1), fixes: [entry] })} `, // not written our way
    serialize({ generated_at: minutesAgo(60), fixes: [entry] }), // older than the one in place
    '{"format":1}',
    serialize({ generated_at: minutesAgo(1), fixes: [entry, { ...entry, cve: 'CVE-2026-1001', quote: 'CVE-2026-1001', source_url: 'https://github.com/evil/server/releases/tag/v2.1.4' }] }), // another repository
  ]) {
    prepare(text);
    assert.notEqual((await run('sign.mjs', [out], { FEED_SIGNING_KEY: current.secret })).code, 0, text.slice(0, 80));
    assert.deepEqual(readFileSync(join(root, 'feed/feed.json.gz')), before);
  }
  prepare(serialize({ generated_at: minutesAgo(1), fixes: [entry] }));
  writeFileSync(join(out, 'sources.json'), '[]\n');
  assert.equal((await run('sign.mjs', [out], { FEED_SIGNING_KEY: backup.secret })).code, 0);
  assert.equal(readFileSync(join(root, 'feed/sources.json'), 'utf8'), '[]\n');
  assert.equal((await run('verify.mjs')).code, 0);

  // The current key is stolen: the feed just signed by the backup key stays valid once the stolen one is gone.
  const renewed = newKey();
  writeFileSync(join(root, 'keys/current.pub.pem'), backup.open);
  writeFileSync(join(root, 'keys/backup.pub.pem'), renewed.open);
  assert.equal((await run('verify.mjs')).code, 0);
  prepare(serialize({ generated_at: minutesAgo(0), fixes: [entry] }));
  assert.notEqual((await run('sign.mjs', [out], { FEED_SIGNING_KEY: current.secret })).code, 0);
  assert.equal((await run('sign.mjs', [out], { FEED_SIGNING_KEY: backup.secret })).code, 0);
  writeFileSync(join(root, 'keys/current.pub.pem'), current.open);
  writeFileSync(join(root, 'keys/backup.pub.pem'), backup.open);

  // The feed is lost while its signature or its history is there: this is not a first run, even accepted.
  rmSync(join(root, 'feed/feed.json.gz'));
  const lost = await run('sign.mjs', [out], { FEED_SIGNING_KEY: current.secret, ACCEPT_VOLUME: 'true' });
  assert.notEqual(lost.code, 0);
  assert.match(lost.output, /The feed in place is missing/);
});

test('what the model read is signed when the reading is on, unless a person took it back', async () => {
  rmSync(join(root, 'feed'), { recursive: true, force: true });
  const settings = JSON.parse(readFileSync(join(root, 'reading.json'), 'utf8'));
  const read = { ...entry, method: 'ai_reading' };
  const env = { FEED_SIGNING_KEY: current.secret, ACCEPT_VOLUME: 'true' };
  prepare(serialize({ generated_at: minutesAgo(10), fixes: [read] }));
  writeFileSync(join(root, 'reading.json'), JSON.stringify({ ...settings, enabled: false }));
  assert.match((await run('sign.mjs', [out], env)).output, /the reading by a model is off/);

  writeFileSync(join(root, 'reading.json'), JSON.stringify({ ...settings, enabled: true }));
  writeFileSync(join(out, 'readings.json'), '[]\n');
  const signed = await run('sign.mjs', [out], env);
  assert.equal(signed.code, 0, signed.output);
  assert.equal(readFileSync(join(root, 'feed/readings.json'), 'utf8'), '[]\n');

  prepare(serialize({ generated_at: minutesAgo(5), fixes: [read] }));
  for (const [refused, problem] of [['[{"cve":"CVE-2026-1000","product":"server","why":"Not this server."}]', /took this entry back/], ['[{"cve":"CVE-2026-1000","product":"server"}]', /refused\.json is not valid/]]) {
    writeFileSync(join(root, 'refused.json'), refused);
    assert.match((await run('sign.mjs', [out], env)).output, problem);
  }
  writeFileSync(join(root, 'refused.json'), '[]\n');
  assert.equal((await run('sign.mjs', [out], env)).code, 0);

  rmSync(join(out, 'readings.json'));
  rmSync(join(root, 'feed'), { recursive: true });
  for (const name of ['reading.json', 'refused.json']) cpSync(new URL(`../${name}`, import.meta.url), join(root, name));
});

test('the example of FORMAT.md verifies with its test key only', async () => {
  const example = new URL('../example/', import.meta.url).pathname;
  assert.equal((await run('verify.mjs', [join(example, 'feed.json.gz'), join(example, 'test-key.pub.pem')])).code, 0);
  assert.equal((await run('verify.mjs', [join(example, 'feed.json.gz')])).code, 1);
});

test('freshness: 0 when recent, 1 after 24 hours, 2 when unreadable or badly signed', async (t) => {
  const files = new Map();
  const put = (name, hours, secret = current.secret) => {
    const packed = compress(serialize({ generated_at: minutesAgo(hours * 60), fixes: [entry] }));
    files.set(`/${name}`, packed);
    files.set(`/${name}.sig`, sign(packed, secret, [publicKey(current.open), publicKey(stranger.open)]));
  };
  put('recent', 7);
  put('old', 25);
  put('foreign', 1, stranger.secret);
  const server = createServer((request, response) => {
    const body = files.get(request.url);
    response.writeHead(body ? 200 : 404).end(body);
  });
  await new Promise((ready) => { server.listen(0, '127.0.0.1', ready); });
  t.after(() => server.close());
  const code = async (name) => (await run('check-freshness.mjs', [`http://127.0.0.1:${server.address().port}/${name}`])).code;
  assert.deepEqual([await code('recent'), await code('old'), await code('foreign'), await code('absent')], [0, 1, 2, 2]);

  // A source that failed is said at once, and counts as an alarm as late as the feed itself.
  for (const [hours, expected] of [[3, 0], [25, 1]]) {
    files.set('/sources.json', JSON.stringify([{ product: 'server', since: minutesAgo(hours * 60), why: 'GitHub answered 502\u001b[2J', doubts: {} }]));
    const { code: exit, output } = await run('check-freshness.mjs', [`http://127.0.0.1:${server.address().port}/recent`]);
    assert.equal(exit, expected);
    assert.match(output, new RegExp(`Not read for ${hours}\\.0 hours: server \\(GitHub answered 502\\[2J\\)`));
  }
});
