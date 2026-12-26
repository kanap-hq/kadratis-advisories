// Verifies a feed: node verify.mjs [feed.json.gz] [public key…]
// Without a key, it takes both keys of keys/. The signature is read next to the feed (.sig).
// Exit code: 0 when the signature and the content are valid, 1 otherwise.

import { readFileSync } from 'node:fs';
import { decompress, parse } from './src/feed.mjs';
import { ROOT } from './src/place.mjs';
import { publicKey, readPublicKeys, verify } from './src/signature.mjs';

const [file = new URL('feed/feed.json.gz', ROOT), ...keyFiles] = process.argv.slice(2);
try {
  const bytes = readFileSync(file);
  const signature = readFileSync(file instanceof URL ? new URL(`${file}.sig`) : `${file}.sig`, 'utf8');
  const keys = keyFiles.length ? keyFiles.map((name) => publicKey(readFileSync(name, 'utf8'))) : readPublicKeys(new URL('keys/', ROOT));
  if (!verify(bytes, signature, keys)) throw new Error('wrong signature');
  const feed = parse(decompress(bytes));
  console.log(`Valid. Format ${feed.format}, written ${feed.generated_at}, ${feed.fixes.length} entries.`);
} catch (error) {
  console.error(`Not valid: ${error.message}`);
  process.exitCode = 1;
}
