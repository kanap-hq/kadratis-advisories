// A quote is copied from the page as written. When the version and the CVE stand in two places of the page,
// it holds both passages, in the order of the page, with a mark between them.

export const ELISION = ' […] ';

/** Whether `quote` is in `notes` word for word: each of its passages, in order. */
export function quotes(notes, quote) {
  let from = 0;
  return quote.split(ELISION).every((passage) => {
    const at = passage ? notes.indexOf(passage, from) : -1;
    from = at + passage.length;
    return at >= 0;
  });
}
