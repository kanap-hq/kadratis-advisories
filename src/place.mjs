// The feed in place in the repository: `feed/` and its signature, `keys/`.

import { existsSync, readFileSync } from 'node:fs';
import { decompress, parse } from './feed.mjs';
import { readPublicKeys, verify } from './signature.mjs';

export const ROOT = new URL('../', import.meta.url);

/**
 * The published feed, once its signature is verified. Null before the first publication: a feed that is
 * missing while its signature or its list of withdrawals is there was lost, and nothing starts again from zero.
 */
export function readPrevious(root = ROOT) {
  const file = new URL('feed/feed.json.gz', root);
  if (!existsSync(file)) {
    const traces = ['feed/feed.json.gz.sig', 'feed/withdrawn.json'].filter((name) => existsSync(new URL(name, root)));
    if (traces.length > 0) throw new Error(`The feed in place is missing, but ${traces.join(' and ')} is there: restore the last commit of the robot`);
    return null;
  }
  const bytes = readFileSync(file);
  const signature = readFileSync(new URL('feed/feed.json.gz.sig', root), 'utf8');
  if (!verify(bytes, signature, readPublicKeys(new URL('keys/', root)))) throw new Error('The feed in place has a wrong signature');
  return parse(decompress(bytes));
}

export function readWithdrawn(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : [];
}

export const writeWithdrawn = (items) => (items.length ? `[\n${items.map((item) => JSON.stringify(item)).join(',\n')}\n]\n` : '[]\n');
