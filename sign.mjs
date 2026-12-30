// Signs the feed prepared by build.mjs and puts it in place: node sign.mjs <folder>
// The private key comes from FEED_SIGNING_KEY. It is never written, nor printed.

import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const pem = process.env.FEED_SIGNING_KEY;
delete process.env.FEED_SIGNING_KEY;
const folder = process.argv[2];
if (!folder || !pem) {
  console.error('Usage: FEED_SIGNING_KEY=… node sign.mjs <folder>');
  process.exit(2);
}

const { checkContinuity, checkProducts, checkVolume, stillRead, volumeOf } = await import('./src/checks.mjs');
const { readFailing, withoutPrecautions } = await import('./src/failing.mjs');
const { compress, parse, serialize } = await import('./src/feed.mjs');
const { readPrevious, ROOT, writeWithdrawn } = await import('./src/place.mjs');
const { readProducts } = await import('./src/products.mjs');
const { readPublicKeys, sign } = await import('./src/signature.mjs');

const text = readFileSync(join(resolve(folder), 'feed.json'), 'utf8');
const withdrawn = JSON.parse(readFileSync(join(resolve(folder), 'withdrawn.json'), 'utf8'));
const failingFile = new URL('feed/sources.json', ROOT);
const previous = withoutPrecautions(readPrevious(), readFailing(failingFile));
const next = parse(text);
// What is signed is what this repository writes, byte for byte: nothing else can travel in the file.
if (serialize(next) !== text) throw new Error('The feed is not written the way this repository writes it');
if (Math.abs(Date.now() - Date.parse(next.generated_at)) > 6 * 60 * 60 * 1000) throw new Error('The feed was not prepared by this pass');
const products = readProducts();
checkProducts(next.fixes, products);
checkContinuity(previous, next, withdrawn);
const compared = stillRead(previous, products);
const volume = volumeOf(compared, next);
console.log(`Fixed versions: ${volume.added} added, ${volume.removed} removed, ${volume.before} before.`);
checkVolume(compared, next, process.env.ACCEPT_VOLUME === 'true');

const bytes = compress(text);
const signature = sign(bytes, pem, readPublicKeys(new URL('keys/', ROOT)));
mkdirSync(new URL('feed/', ROOT), { recursive: true });
writeFileSync(new URL('feed/feed.json.gz', ROOT), bytes);
writeFileSync(new URL('feed/feed.json.gz.sig', ROOT), signature);
writeFileSync(new URL('feed/withdrawn.json', ROOT), writeWithdrawn(withdrawn));
for (const [name, target] of [['sources.json', failingFile], ['readings.json', new URL('feed/readings.json', ROOT)]]) {
  const file = join(resolve(folder), name);
  if (existsSync(file)) copyFileSync(file, target);
}
console.log(`Signed: ${next.fixes.length} entries, ${bytes.length} bytes.`);
