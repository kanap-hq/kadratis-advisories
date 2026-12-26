// Ed25519 over the exact bytes of the compressed feed.

import { createPrivateKey, createPublicKey, sign as signBytes, verify as verifyBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

/** The public keys a feed can be signed with: the current one, and the backup one. */
export const KEY_FILES = ['current.pub.pem', 'backup.pub.pem'];

/** Reads both public keys of `directory` (an URL ending with `/`). Both must be there. */
export function readPublicKeys(directory) {
  return KEY_FILES.map((name) => publicKey(readFileSync(new URL(name, directory), 'utf8')));
}

export function publicKey(pem) {
  // Node also accepts a private key here, and derives the public one: a private key must never sit in a file.
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n/.test(pem)) throw new Error('Not a public key');
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Not an Ed25519 public key');
  return key;
}

/** The signature as the feed carries it: base64 on one line. Refuses a key the readers do not know. */
export function sign(bytes, privatePem, publicKeys) {
  let key;
  try {
    key = createPrivateKey(privatePem);
  } catch {
    // The original error could describe the key.
    throw new Error('The signing key cannot be read');
  }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('The signing key is not an Ed25519 key');
  const text = `${signBytes(null, bytes, key).toString('base64')}\n`;
  if (!verify(bytes, text, publicKeys)) throw new Error('The signing key matches none of the public keys');
  return text;
}

/** Whether one of the public keys signed these bytes. */
export function verify(bytes, signatureText, publicKeys) {
  const text = String(signatureText).trim();
  if (!/^[A-Za-z0-9+/]{86}==$/.test(text)) return false;
  const signature = Buffer.from(text, 'base64');
  return publicKeys.some((key) => verifyBytes(null, bytes, key, signature));
}
