// Asks for a secret in a terminal, and hands it to GitHub. What is typed is never shown: a star stands for each
// character, so that a paste that did not work is seen at once.

import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline/promises';

const [CTRL_C, CTRL_V, BACKSPACE, DELETE] = ['\u0003', '\u0016', '\b', '\u007f'];
/** The two marks that some terminals put around a paste. */
const PASTE_MARKS = /\u001b\[20[01]~/g;

/** The secret typed at `input`, a terminal. Fails when there is none, or on Ctrl+C. */
export async function askSecret(label, { input = process.stdin, output = process.stderr } = {}) {
  if (!input.isTTY) throw new Error('No terminal to type the key in');
  return new Promise((resolve, reject) => {
    let secret = '';
    const end = (settle, value) => {
      input.off('data', read);
      input.setRawMode(false);
      input.pause();
      output.write('\n');
      settle(value);
    };
    function read(chunk) {
      for (const char of String(chunk).replace(PASTE_MARKS, '')) {
        if (char === CTRL_C) return end(reject, new Error('Stopped'));
        if (char === '\r' || char === '\n') {
          if (secret) return end(resolve, secret);
        } else if (char === CTRL_V) {
          output.write('\n(Here, Ctrl+V does not paste: use Ctrl+Shift+V, or the right button of the mouse)\n');
        } else if (char === DELETE || char === BACKSPACE) {
          if (secret) output.write('\b \b');
          secret = secret.slice(0, -1);
        } else if (/[!-~]/.test(char)) {
          secret += char;
          output.write('*');
        }
      }
    }
    // Before the label: from the moment it asks, the terminal shows nothing by itself.
    input.setRawMode(true);
    output.write(label);
    input.setEncoding('utf8');
    input.on('data', read);
    input.resume();
  });
}

/** Whether the person answers yes. An empty answer is a no. */
export async function confirm(question, { input = process.stdin, output = process.stderr } = {}) {
  const lines = createInterface({ input, output });
  try {
    return /^(?:y|yes|o|oui)$/i.test((await lines.question(`${question} [y/N] `)).trim());
  } finally {
    lines.close();
  }
}

/** Saves `secret` in `repository`, with the rights of `gh`. It goes through a pipe: no file, no command line. */
export function saveSecret(name, secret, repository, start = spawn) {
  return new Promise((resolve, reject) => {
    const child = start('gh', ['secret', 'set', name, '--repo', repository], { stdio: ['pipe', 'ignore', 'inherit'] });
    child.on('error', () => reject(new Error('`gh` could not be run')));
    child.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`gh answered ${code}: the secret is not saved`))));
    child.stdin.on('error', () => {});
    child.stdin.end(secret);
  });
}
