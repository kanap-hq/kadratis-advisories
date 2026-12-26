// Is the published feed alive? node check-freshness.mjs [address of feed.json.gz] [hours]
// Exit code: 0 when it is valid and recent, 1 when it is older than 24 hours, 2 when it cannot be read or verified.

import { COMPRESSED_LIMIT, decompress, parse } from './src/feed.mjs';
import { ROOT } from './src/place.mjs';
import { readPublicKeys, verify } from './src/signature.mjs';

const PUBLISHED = 'https://raw.githubusercontent.com/kanap-hq/kadratis-advisories/main/feed/feed.json.gz';
const [address = PUBLISHED, hours = '24'] = process.argv.slice(2);

async function download(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000), cache: 'no-store' });
  if (!response.ok) throw new Error(`the server answered ${response.status}`);
  if (Number(response.headers.get('content-length')) > COMPRESSED_LIMIT) throw new Error('the file is too large');
  return Buffer.from(await response.arrayBuffer());
}

try {
  const limit = Number(hours);
  if (!(limit > 0)) throw new Error('the number of hours is not valid');
  const [bytes, signature] = [await download(address), await download(`${address}.sig`)];
  if (!verify(bytes, signature.toString('utf8'), readPublicKeys(new URL('keys/', ROOT)))) throw new Error('wrong signature');
  const age = (Date.now() - Date.parse(parse(decompress(bytes)).generated_at)) / 3_600_000;
  const stale = age > limit;
  console.log(`${stale ? 'Stale' : 'Fresh'}: written ${age.toFixed(1)} hours ago.`);
  process.exitCode = stale ? 1 : 0;
} catch (error) {
  console.error(`Cannot read the feed: ${error.message}`);
  process.exitCode = 2;
}
